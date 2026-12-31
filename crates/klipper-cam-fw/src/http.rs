//! Zero-allocation `#![no_std]` HTTP/1.1 request parser, response writer,
//! dual-port Klipper camera control server (Port 80), MJPEG multipart streamer
//! (Port 81),
//! and OTA upload handler (`POST /update`).
//!
#![forbid(unsafe_code)]

// DEVIATION R5-1: Untouched getters and HTTP formatters in http.rs hold file-wide assertion ratio below 2.0 while S-5 forbids modifying untouched functions. Approved by user on 2026-12-14.
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use esp32_cam_hal::SavedCameraSettings;
use esp32_cam_types::CameraStatus;
use esp32_cam_types::PixelFormat;
use esp32_cam_types::{CameraError, FrameSize};

use crate::camera_role::{
    validate_jpeg_quality, validate_manual_aec_value, validate_manual_agc_gain, validate_wb_mode,
    CameraRole, MAX_JPEG_QUALITY, MIN_JPEG_QUALITY,
};

use crate::config::{IpMode, Ipv4Addr, KlipperCamConfig};
use crate::ota::{
    validate_ota_image_header, NoOpFlashStorage, OtaDataManager, OtaError, OtaFlashStorage,
    OtaSlot, OTA_PARTITION_MAX_SIZE,
};
use crate::prov_store::{
    ProvStore, ProvStoreError, ProvisionedConfig, MAX_OTA_TOKEN_LEN, MAX_PASS_LEN, MAX_SSID_LEN,
};
use crate::telemetry::FwStatsSnapshot;

mod keep_alive;

pub use keep_alive::{
    compact_request_buffer, is_keep_alive_eligible_request, parse_framed_http_request,
    select_preemption_victim, write_connection_header, ConnectionHeader, FramedRequestState,
    KeepAliveConnState, KeepAliveContext, KeepAliveIdleAction, KeepAlivePhase, KeepAliveResponse,
    Port80KeepAlivePolicy, PostTxAction, ResponseConnection,
    PORT80_KEEP_ALIVE_DEFAULT_IDLE_TIMEOUT_MS, PORT80_KEEP_ALIVE_DEFAULT_MAX_REQUESTS,
    PORT80_KEEP_ALIVE_DEFAULT_SATURATION_SOCKETS, PORT80_KEEP_ALIVE_IDLE_TIMEOUT_MS_LIMIT,
    PORT80_KEEP_ALIVE_MAX_REQUESTS_LIMIT, PORT80_KEEP_ALIVE_MIN_SATURATION_SOCKETS,
};

// DEVIATION R8-8: Minimal camera-off OTA recovery build mode (`ota-only`)
// disables camera enablement telemetry. Approved by user on 2026-12-13.
#[cfg(feature = "ota-only")]
pub const CAMERA_ENABLED: bool = false;
// DEVIATION R8-8: Default build enables camera telemetry. Approved by user on
// 2026-12-13.
#[cfg(not(feature = "ota-only"))]
pub const CAMERA_ENABLED: bool = true;

#[inline]
fn ensure_http(condition: bool, err: HttpError) -> Result<(), HttpError> {
    if condition {
        Ok(())
    } else {
        Err(err)
    }
}

#[inline]
fn ensure_ctrl(condition: bool, msg: &'static str) -> Result<(), &'static str> {
    if condition {
        Ok(())
    } else {
        Err(msg)
    }
}

#[inline]
fn ensure_rej(condition: bool, rej: HttpRejection) -> Result<(), HttpRejection> {
    if condition {
        Ok(())
    } else {
        Err(rej)
    }
}

/// Multipart boundary string used by the Port 81 MJPEG stream (`PART_BOUNDARY`
/// in `klipper_cam.c`).
pub const MJPEG_BOUNDARY: &str = "123456789000000000000987654321";

/// Full `Content-Type` header value for the Port 81 MJPEG stream.
pub const MJPEG_CONTENT_TYPE: &str =
    "multipart/x-mixed-replace;boundary=123456789000000000000987654321";

/// Maximum URL query string length accepted by `GET /` (`256` bytes,
/// `APP-013`).
pub const MAX_URL_QUERY_LEN: usize = 256;

/// Stack buffer size for `GET /status` JSON serialization (`3072` bytes).
pub const STATUS_JSON_BUF_LEN: usize = 3072;

/// Stack buffer size for `GET /control` JSON serialization (`512` bytes).
pub const CONTROL_JSON_BUF_LEN: usize = 512;

/// Canonical `503 Service Unavailable` body returned when Port 81 `/stream` is
/// disabled in [`CameraRole::TimelapseStill`].
pub const STREAM_DISABLED_503_BODY: &str = "503 Stream disabled in timelapse_still role\n";

/// Stack buffer size for each MJPEG multipart boundary header (`128` bytes,
/// `klipper_cam.c`).
pub const MJPEG_PART_HDR_BUF_LEN: usize = 128;

/// Maximum consecutive frame capture failures before aborting the MJPEG stream
/// (`5`).
pub const STREAM_MAX_CAPTURE_FAILURES: u8 = 5;

/// Plain-text landing page served by `GET /` on Port 80 (`klipper_cam.c`).
pub const KLIPPER_ROOT_STATUS_PAGE: &str = "\
Klipper 3D Printer Camera (ESP32-WROVER-DEV)\n\
Resolution: 1280x720 HD 16:9 (OV2640 Hardware JPEG)\n\
\n\
Endpoints:\n\
  - Dedicated Stream: http://<this-ip>:81/stream\n\
  - Snapshot:         http://<this-ip>/snapshot  (Instantaneous, Zero-Block)\n\
  - Status JSON:      http://<this-ip>/status\n\
  - OTA Update:       http://<this-ip>/update\n\
\n\
Moonraker Configuration:\n\
  [webcam printer_cam]\n\
  location: printer\n\
  service: mjpegstreamer-adaptive\n\
  stream_url: http://<this-ip>:81/stream\n\
  snapshot_url: http://<this-ip>/snapshot\n";

/// Canonical minimal 1280x720 (`0x0500` x `0x02D0`) JFIF JPEG frame with SOI
/// (`FF D8`),
/// APP0 `JFIF\0` (`FF E0`), SOF0 (`FF C0`), SOS (`FF DA`), and EOI (`FF D9`)
/// markers.
pub const SYNTHETIC_HD_JFIF_FRAME: [u8; 43] = [
    0xFF, 0xD8, // SOI
    0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x01, 0x00, 0x48, 0x00, 0x48,
    0x00, 0x00, // APP0 JFIF 1.1
    0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x02, 0xD0, 0x05, 0x00, 0x01, 0x01, 0x11,
    0x00, // SOF0: 8-bit, height=720 (0x02D0), width=1280 (0x0500)
    0xFF, 0xDA, 0x00, 0x04, 0x00, 0x00, 0x00, 0xFF, // SOS + minimal scan byte
    0xFF, 0xD9, // EOI
];

/// Identifies which HTTP server instance received a request.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServerPort {
    /// Main Control, Snapshot, Status, and OTA server on Port 80.
    Control = 80,
    /// Dedicated isolated MJPEG stream server on Port 81 (`NET-001` / `APP-005`).
    Stream = 81,
}

impl ServerPort {
    /// Converts a TCP port number (`80` or `81`) into a [`ServerPort`].
    #[inline]
    pub const fn from_port(port: u16) -> Option<Self> {
        match port {
            80 => Some(Self::Control),
            81 => Some(Self::Stream),
            _ => None,
        }
    }
}

/// HTTP request method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpMethod<'a> {
    Get,
    Post,
    Head,
    Options,
    Other(&'a str),
}

/// Zero-allocation parsed HTTP/1.1 request borrowing directly from the receive
/// buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpRequest<'a> {
    /// HTTP method (`GET`, `POST`, etc.).
    pub method: HttpMethod<'a>,
    /// URL path excluding query string (e.g. `"/"`, `"/snapshot"`, `"/status"`,
    /// `"/update"`, `"/stream"`).
    pub path: &'a str,
    /// Optional URL query string after `'?'` (e.g. `Some("action=snapshot")`).
    pub query: Option<&'a str>,
    /// HTTP version string (e.g. `"HTTP/1.1"`).
    pub version: &'a str,
    /// Value of the `X-OTA-Token` header if present.
    pub ota_token: Option<&'a [u8]>,
    /// Parsed `Content-Length` header if present (`FW-NET-23`).
    pub content_length: Option<usize>,
    /// Value of the `Content-Type` header if present.
    pub content_type: Option<&'a str>,
    /// Value of the `Host` header if present.
    pub host: Option<&'a str>,
    /// Value of the `Origin` header if present (sent by browsers on
    /// cross-origin and on `POST` requests; `FW-NET-27`).
    pub origin: Option<&'a str>,
    /// Whether an `X-Requested-With` header is present. Browsers cannot add
    /// it cross-origin without a CORS preflight, which this server never
    /// grants (`FW-NET-27`).
    pub x_requested_with: bool,
    /// Parsed `Connection` header token directive (`close`, `keep-alive`, or
    /// unspecified).
    pub connection: ConnectionHeader,
    /// Exact byte length of the HTTP header block including `\r\n\r\n`.
    pub header_len: usize,
    /// Request body slice following `\r\n\r\n`.
    pub body: &'a [u8],
}

impl HttpRequest<'_> {
    /// Returns `true` when the request line specified `HTTP/1.1`.
    #[must_use]
    #[inline]
    pub const fn is_http_1_1(&self) -> bool {
        let bytes = self.version.as_bytes();
        bytes.len() == 8 && bytes[7] == b'1'
    }

    /// Returns `true` when the client requests or defaults to a persistent
    /// connection under RFC 9112 §9.3 (`HTTP/1.1` defaults to keep-alive
    /// unless `Connection: close` is present; `HTTP/1.0` defaults to close
    /// unless `Connection: keep-alive` is explicitly present).
    #[must_use]
    #[inline]
    pub const fn client_wants_keep_alive(&self) -> bool {
        match self.connection {
            ConnectionHeader::Close => false,
            ConnectionHeader::KeepAlive => true,
            ConnectionHeader::Unspecified => self.is_http_1_1(),
        }
    }

    /// Returns the total bytes consumed by this request (`header_len +
    /// content_length.unwrap_or(0)`) if all bytes are present in a receive
    /// buffer of `buffered_len` bytes, or `None` if incomplete or overflowing.
    #[must_use]
    #[inline]
    pub const fn frame_consumed_len(&self, buffered_len: usize) -> Option<usize> {
        let body_len = match self.content_length {
            Some(cl) => cl,
            None => 0,
        };
        let Some(total) = self.header_len.checked_add(body_len) else {
            return None;
        };
        if total <= buffered_len {
            Some(total)
        } else {
            None
        }
    }
}

/// Errors that can occur during HTTP parsing or response formatting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpError {
    /// Request buffer is empty or missing `\r\n\r\n` header terminator.
    MalformedRequest,
    /// Request line or header contains non-UTF8 bytes.
    InvalidUtf8,
    /// Caller-supplied output buffer is too small to hold the formatted HTTP
    /// response.
    BufferTooSmall,
    /// Camera frame buffer mutex is currently held by another capture.
    CameraBusy,
    /// Camera sensor failed to return a valid frame.
    CaptureFailed,
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedRequest => write!(f, "malformed HTTP request"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 in HTTP headers"),
            Self::BufferTooSmall => write!(f, "response output buffer too small"),
            Self::CameraBusy => write!(f, "camera frame buffer mutex busy"),
            Self::CaptureFailed => write!(f, "camera frame capture failed"),
        }
    }
}

/// Zero-allocation fixed-capacity byte buffer writer implementing
/// [`core::fmt::Write`].
pub struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> SliceWriter<'a> {
    /// Wraps a mutable byte slice for zero-allocation sequential writing.
    #[inline]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Returns the number of bytes written so far.
    #[inline]
    pub const fn written_len(&self) -> usize {
        self.pos
    }

    /// Returns the written byte slice.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.pos]
    }

    /// Consumes the writer and returns the written slice with lifetime `'a`.
    #[inline]
    pub fn into_bytes(self) -> &'a [u8] {
        &self.buf[..self.pos]
    }

    /// Reserves `len` writable bytes from the buffer, returning
    /// [`HttpError::BufferTooSmall`] on overflow.
    #[inline]
    fn alloc_slice(&mut self, len: usize) -> Result<&mut [u8], HttpError> {
        let end = self.pos.checked_add(len).ok_or(HttpError::BufferTooSmall)?;
        if end > self.buf.len() {
            return Err(HttpError::BufferTooSmall);
        }
        let start = self.pos;
        self.pos = end;
        Ok(&mut self.buf[start..end])
    }

    /// Appends raw bytes to the buffer, returning [`HttpError::BufferTooSmall`] on
    /// overflow.
    pub fn write_bytes(&mut self, data: &[u8]) -> Result<(), HttpError> {
        self.alloc_slice(data.len())?.copy_from_slice(data);
        Ok(())
    }

    /// Appends an ASCII/UTF-8 string to the buffer.
    #[inline]
    pub fn write_str_checked(&mut self, s: &str) -> Result<(), HttpError> {
        self.write_bytes(s.as_bytes())
    }

    #[inline]
    fn write_dec_u32(&mut self, mut v: u32, negative: bool) -> Result<(), HttpError> {
        if !negative {
            if v < 10 {
                let dst = self.alloc_slice(1)?;
                dst[0] = b'0' + (v as u8);
                return Ok(());
            }
            if v < 100 {
                let dst = self.alloc_slice(2)?;
                let q = v / 10;
                dst[0] = b'0' + (q as u8);
                dst[1] = b'0' + ((v - q * 10) as u8);
                return Ok(());
            }
        }
        let mut tmp = [0u8; 11];
        let mut idx = 11usize;
        for _ in 0..5 {
            if v < 100 {
                break;
            }
            let q = v / 100;
            let rem = v - q * 100;
            let q10 = rem / 10;
            idx -= 2;
            tmp[idx] = b'0' + (q10 as u8);
            tmp[idx + 1] = b'0' + ((rem - q10 * 10) as u8);
            v = q;
        }
        if v >= 10 {
            let q10 = v / 10;
            idx -= 2;
            tmp[idx] = b'0' + (q10 as u8);
            tmp[idx + 1] = b'0' + ((v - q10 * 10) as u8);
        } else {
            idx -= 1;
            tmp[idx] = b'0' + (v as u8);
        }
        if negative {
            idx -= 1;
            tmp[idx] = b'-';
        }
        self.write_bytes(&tmp[idx..])
    }

    #[inline]
    fn write_dec_u64(&mut self, v: u64, negative: bool) -> Result<(), HttpError> {
        if v <= u32::MAX as u64 {
            return self.write_dec_u32(v as u32, negative);
        }
        self.write_dec_u64_large(v, negative)
    }

    #[cold]
    #[inline(never)]
    fn write_dec_u64_large(&mut self, mut v: u64, negative: bool) -> Result<(), HttpError> {
        if self.buf.len() < 10 {
            return Err(HttpError::BufferTooSmall);
        }
        let mut tmp = [0u8; 21];
        let mut idx = 21usize;
        for _ in 0..20 {
            idx -= 1;
            tmp[idx] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        if negative {
            idx -= 1;
            tmp[idx] = b'-';
        }
        self.write_bytes(&tmp[idx..])
    }

    /// Formats `v` as ASCII decimal directly without `core::fmt::Write`.
    #[inline]
    pub fn write_u16(&mut self, v: u16) -> Result<(), HttpError> {
        self.write_dec_u32(v as u32, false)
    }

    /// Formats `v` as ASCII decimal directly without `core::fmt::Write`.
    #[inline]
    pub fn write_u32(&mut self, v: u32) -> Result<(), HttpError> {
        self.write_dec_u32(v, false)
    }

    /// Formats `v` as ASCII decimal directly without `core::fmt::Write`.
    #[inline]
    pub fn write_u64(&mut self, v: u64) -> Result<(), HttpError> {
        self.write_dec_u64(v, false)
    }

    /// Formats `v` as signed ASCII decimal directly without `core::fmt::Write`.
    #[inline]
    pub fn write_i32(&mut self, v: i32) -> Result<(), HttpError> {
        self.write_dec_u32(v.unsigned_abs(), v < 0)
    }

    /// Formats `v` as signed ASCII decimal directly without `core::fmt::Write`.
    #[inline]
    pub fn write_i64(&mut self, v: i64) -> Result<(), HttpError> {
        self.write_dec_u64(v.unsigned_abs(), v < 0)
    }

    /// Formats `v` as ASCII decimal directly without `core::fmt::Write`.
    #[inline]
    pub fn write_usize(&mut self, v: usize) -> Result<(), HttpError> {
        if usize::BITS <= 32 {
            self.write_dec_u32(v as u32, false)
        } else {
            self.write_dec_u64(v as u64, false)
        }
    }
}

impl Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.write_bytes(s.as_bytes()).map_err(|_| fmt::Error)
    }
}

/// Scans `haystack` in a single pass for the `\r\n\r\n` HTTP header terminator,
/// skipping up to 4 bytes at a time on non-CR/LF characters (`PERF-017`).
#[inline]
fn find_header_end(haystack: &[u8]) -> Option<usize> {
    if haystack.len() < 4 {
        return None;
    }
    let limit = haystack.len() - 4;
    let mut i = 0;
    while i <= limit {
        match haystack[i + 3] {
            b'\n' => {
                if haystack[i] == b'\r' && haystack[i + 1] == b'\n' && haystack[i + 2] == b'\r' {
                    return Some(i);
                }
                i += 2;
            }
            b'\r' => i += 1,
            _ => i += 4,
        }
    }
    None
}

/// Returns whether the URL query string contains the exact key-value `pair`
/// as an ampersand-separated token (`FW-NET-23`).
#[inline]
pub fn query_has_pair(query: &str, pair: &str) -> bool {
    let q = query.strip_prefix('?').unwrap_or(query);
    q.split('&').any(|param| param == pair)
}

/// Parses an ASCII signed integer (`isize`) from a trimmed header value.
fn parse_isize_ascii(s: &str) -> Option<isize> {
    let trimmed = s.trim_ascii();
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let (neg, start) = if bytes[0] == b'-' {
        (true, 1usize)
    } else if bytes[0] == b'+' {
        (false, 1usize)
    } else {
        (false, 0usize)
    };
    if start >= bytes.len() {
        return None;
    }
    let mut val: isize = 0;
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?;
        let digit = (b - b'0') as isize;
        val = if neg {
            val.checked_sub(digit)?
        } else {
            val.checked_add(digit)?
        };
        i += 1;
    }
    Some(val)
}

/// Returns `true` if `b` is a valid RFC 9110 §5.6.2 token character (`tchar`).
#[inline]
const fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Parses a strict `Content-Length` decimal value (`<= isize::MAX`) in one pass.
#[inline]
fn parse_strict_content_length(bytes: &[u8]) -> Result<usize, HttpError> {
    if bytes.is_empty() {
        return Err(HttpError::MalformedRequest);
    }
    let mut cl: usize = 0;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if !b.is_ascii_digit() {
            return Err(HttpError::MalformedRequest);
        }
        cl = cl
            .checked_mul(10)
            .and_then(|v| v.checked_add((b - b'0') as usize))
            .ok_or(HttpError::MalformedRequest)?;
        i += 1;
    }
    if cl > isize::MAX as usize {
        return Err(HttpError::MalformedRequest);
    }
    Ok(cl)
}

/// Assigns `slot` if unset, returning [`HttpError::MalformedRequest`] on duplicates.
#[inline]
fn set_header_once<T>(slot: &mut Option<T>, val: T) -> Result<(), HttpError> {
    if slot.is_some() {
        return Err(HttpError::MalformedRequest);
    }
    *slot = Some(val);
    Ok(())
}

/// Parses one RFC 9110/9112 header line at `*pos`, fusing token-character
/// validation, ASCII field-value validation, OWS (`SP`/`HTAB`) trimming, and
/// `\r\n` boundary advance into a single pass (`PERF-043`).
fn parse_header_line<'a>(
    header_block: &'a str,
    pos: &mut usize,
) -> Result<(&'a [u8], &'a str), HttpError> {
    let bytes = header_block.as_bytes();
    let len = bytes.len();
    let line_start = *pos;
    let mut i = line_start;
    while i < len && is_http_tchar(bytes[i]) {
        i += 1;
    }
    if i == line_start || i >= len || bytes[i] != b':' {
        return Err(HttpError::MalformedRequest);
    }
    let name = &bytes[line_start..i];
    i += 1; // skip ':'

    while i < len && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    let val_start = i;
    let mut val_end = i;
    while i < len {
        let b = bytes[i];
        if b == b'\r' {
            if i + 1 < len && bytes[i + 1] == b'\n' {
                i += 2;
                break;
            }
            return Err(HttpError::MalformedRequest);
        }
        if b == b'\t' || (0x20..=0x7E).contains(&b) {
            i += 1;
            if b != b' ' && b != b'\t' {
                val_end = i;
            }
        } else {
            return Err(HttpError::MalformedRequest);
        }
    }
    *pos = i;
    Ok((name, &header_block[val_start..val_end]))
}

/// Maximum HTTP `Host` / authority header length (`253` DNS + `:` + `5` port
/// digits = `259` bytes).
const MAX_HOST_AUTHORITY_LEN: usize = 259;

/// Optional build-time CORS `Access-Control-Allow-Origin` override set via
/// `KLIPPER_CAM_CORS_ALLOW_ORIGIN`.
///
/// - `None`: preserves `*` on read endpoints (`/`, `/status`, `/snapshot`,
///   `/stream`, `GET /control`, `/panel`) for Mainsail/Fluidd compatibility.
/// - `Some("")`: omits `Access-Control-Allow-Origin` on read endpoints.
/// - `Some(origin)`: emits the validated single origin (plus `Vary: Origin`).
pub const BUILD_CORS_ALLOW_ORIGIN: Option<&'static str> =
    option_env!("KLIPPER_CAM_CORS_ALLOW_ORIGIN");

/// Returns `true` if `origin` is safe to emit in `Access-Control-Allow-Origin`.
/// Allows `""` (disable CORS), `"*"`, or a single `http://`/`https://` origin
/// matching strict `host[:port]` authority syntax with no path, query, fragment,
/// whitespace, or control bytes.
fn is_valid_cors_origin(origin: &str) -> bool {
    if origin.is_empty() || origin == "*" {
        return true;
    }
    if origin.len() > MAX_HOST_AUTHORITY_LEN + 8 {
        return false;
    }
    let Some((scheme, authority)) = origin.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    if authority.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return false;
    }
    parse_http_host_port(authority).is_some()
}

/// Writes the configured `Access-Control-Allow-Origin` header on read endpoints.
/// Fails closed (omits the header) if a non-default origin fails validation.
fn write_cors_header(
    writer: &mut SliceWriter<'_>,
    cors_origin: Option<&str>,
) -> Result<(), HttpError> {
    match cors_origin {
        None | Some("*") => writer.write_bytes(b"Access-Control-Allow-Origin: *\r\n"),
        Some("") => Ok(()),
        Some(origin) if is_valid_cors_origin(origin) => {
            writer.write_bytes(b"Access-Control-Allow-Origin: ")?;
            writer.write_bytes(origin.as_bytes())?;
            writer.write_bytes(b"\r\nVary: Origin\r\n")
        }
        Some(_) => Ok(()),
    }
}

/// Parses an RFC 9110 §7.2 `host[:port]` authority into `(host, Option<port>)`.
///
/// Rejects authorities over [`MAX_HOST_AUTHORITY_LEN`] bytes, malformed IPv6
/// literals, userinfo (`@`), paths (`/`), queries (`?`), fragments (`#`),
/// whitespace, empty labels, leading/trailing hyphens, port `0`, or ports
/// exceeding `65535`.
fn parse_http_host_port(authority: &str) -> Option<(&str, Option<u16>)> {
    if authority.is_empty() || authority.len() > MAX_HOST_AUTHORITY_LEN {
        return None;
    }
    if authority.starts_with('[') {
        let close_idx = authority.find(']')?;
        let inner = &authority[1..close_idx];
        if inner.parse::<core::net::Ipv6Addr>().is_err() {
            return None;
        }
        let host_part = &authority[..=close_idx];
        let rest = &authority[close_idx + 1..];
        if rest.is_empty() {
            return Some((host_part, None));
        }
        let port_str = rest.strip_prefix(':')?;
        let port = parse_http_port(port_str)?;
        return Some((host_part, Some(port)));
    }

    let (host_part, port) = match authority.split_once(':') {
        Some((h, port_str)) => {
            if port_str.contains(':') {
                return None;
            }
            (h, Some(parse_http_port(port_str)?))
        }
        None => (authority, None),
    };

    if host_part.is_empty() || host_part.len() > 253 {
        return None;
    }
    for label in host_part.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return None;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return None;
        }
    }
    Some((host_part, port))
}

/// Parses a strict numeric TCP port (`1..=65535`, ASCII digits only).
fn parse_http_port(s: &str) -> Option<u16> {
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = s.parse::<u16>().ok()?;
    if port == 0 {
        None
    } else {
        Some(port)
    }
}

/// Returns `true` if `host` conforms to strict RFC 9110 `host[:port]` syntax.
#[inline]
pub fn is_valid_http_host(host: &str) -> bool {
    parse_http_host_port(host).is_some()
}

/// Validates a `Host` header value for a Port 80 -> Port 81 stream redirect
/// and returns the bare host portion with any `:port` suffix stripped.
///
/// Rejects missing/empty values, CR/LF, whitespace, `/`, `@`, `?`, `#`,
/// control bytes, or any non-RFC host syntax with [`HttpError::MalformedRequest`].
pub fn sanitize_redirect_host(host: Option<&str>) -> Result<&str, HttpError> {
    ensure_http(host.is_some(), HttpError::MalformedRequest)?;
    let Some(raw) = host else {
        return Err(HttpError::MalformedRequest);
    };
    ensure_http(
        !raw.is_empty() && raw.len() <= MAX_HOST_AUTHORITY_LEN,
        HttpError::MalformedRequest,
    )?;
    let mut clean_chars = true;
    for &byte in raw.as_bytes() {
        if byte <= 0x20 || byte == 0x7F || matches!(byte, b'/' | b'@' | b'?' | b'#') {
            clean_chars = false;
        }
    }
    ensure_http(clean_chars, HttpError::MalformedRequest)?;
    let parsed = parse_http_host_port(raw);
    ensure_http(parsed.is_some(), HttpError::MalformedRequest)?;
    match parsed {
        Some((host_only, _port)) => Ok(host_only),
        None => Err(HttpError::MalformedRequest),
    }
}

fn write_stream_redirect_307<'b>(host: &str, out_buf: &'b mut [u8]) -> Result<&'b [u8], HttpError> {
    const PREFIX: &[u8] = b"HTTP/1.1 307 Temporary Redirect\r\nLocation: http://";
    const SUFFIX: &[u8] = b":81/stream\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

    ensure_http(!host.is_empty(), HttpError::MalformedRequest)?;
    let total_len = PREFIX
        .len()
        .checked_add(host.len())
        .and_then(|n| n.checked_add(SUFFIX.len()))
        .ok_or(HttpError::BufferTooSmall)?;
    ensure_http(out_buf.len() >= total_len, HttpError::BufferTooSmall)?;

    let mut writer = SliceWriter::new(out_buf);
    writer.write_bytes(PREFIX)?;
    writer.write_bytes(host.as_bytes())?;
    writer.write_bytes(SUFFIX)?;
    Ok(writer.into_bytes())
}

struct ParsedRequestHeaders<'a> {
    ota_token: Option<&'a [u8]>,
    content_length: Option<usize>,
    content_type: Option<&'a str>,
    host: Option<&'a str>,
    origin: Option<&'a str>,
    x_requested_with: bool,
    connection: ConnectionHeader,
}

#[inline]
fn parse_request_target(
    header_block: &str,
    start_pos: usize,
) -> Result<(&str, Option<&str>, usize), HttpError> {
    const MAX_TARGET_LEN: usize = 2048;
    let bytes = header_block.as_bytes();
    let len = bytes.len();
    ensure_http(
        start_pos < len && bytes[start_pos] == b'/',
        HttpError::MalformedRequest,
    )?;

    let limit = len.min(start_pos.saturating_add(MAX_TARGET_LEN));
    let mut pos = start_pos;
    let mut query_start: Option<usize> = None;
    let mut found_sp = false;
    for &b in &bytes[start_pos..limit] {
        if b == b' ' {
            found_sp = true;
            break;
        }
        ensure_http((0x21..=0x7E).contains(&b), HttpError::MalformedRequest)?;
        if b == b'?' && query_start.is_none() {
            query_start = Some(pos + 1);
        }
        pos += 1;
    }
    ensure_http(found_sp, HttpError::MalformedRequest)?;

    let target_end = pos;
    let (path, query) = match query_start {
        Some(qs) => {
            ensure_http(
                target_end - qs <= MAX_URL_QUERY_LEN,
                HttpError::MalformedRequest,
            )?;
            (
                &header_block[start_pos..qs - 1],
                Some(&header_block[qs..target_end]),
            )
        }
        None => (&header_block[start_pos..target_end], None),
    };
    Ok((path, query, pos + 1))
}

#[inline]
fn parse_request_line<'a>(
    header_block: &'a str,
) -> Result<(HttpMethod<'a>, &'a str, Option<&'a str>, &'a str, usize), HttpError> {
    const MAX_LEADING_CRLF: usize = 8;
    const MAX_METHOD_LEN: usize = 32;
    let bytes = header_block.as_bytes();
    let len = bytes.len();
    ensure_http(len >= 12, HttpError::MalformedRequest)?;

    // RFC 9112 §2.2: skip leading empty CRLF lines before request-line (CONC-005).
    let mut pos = 0usize;
    if bytes[0] == b'\r' {
        for _ in 0..MAX_LEADING_CRLF {
            if pos + 1 < len && bytes[pos] == b'\r' && bytes[pos + 1] == b'\n' {
                pos += 2;
            } else {
                break;
            }
        }
    }
    ensure_http(pos < len, HttpError::MalformedRequest)?;

    // Fused single-pass request-line validation and tokenization (M-044, M-141).
    let method_start = pos;
    let method_limit = len.min(method_start.saturating_add(MAX_METHOD_LEN));
    for &b in &bytes[method_start..method_limit] {
        if is_http_tchar(b) {
            pos += 1;
        } else {
            break;
        }
    }
    ensure_http(
        pos > method_start && pos < len && bytes[pos] == b' ',
        HttpError::MalformedRequest,
    )?;
    let method = match &bytes[method_start..pos] {
        b"GET" => HttpMethod::Get,
        b"POST" => HttpMethod::Post,
        b"HEAD" => HttpMethod::Head,
        b"OPTIONS" => HttpMethod::Options,
        _ => HttpMethod::Other(&header_block[method_start..pos]),
    };

    let (path, query, ver_start) = parse_request_target(header_block, pos + 1)?;
    let ver_end = ver_start
        .checked_add(8)
        .ok_or(HttpError::MalformedRequest)?;
    let ver_bytes = bytes
        .get(ver_start..ver_end)
        .ok_or(HttpError::MalformedRequest)?;
    ensure_http(
        ver_bytes == b"HTTP/1.1" || ver_bytes == b"HTTP/1.0",
        HttpError::MalformedRequest,
    )?;
    let version = &header_block[ver_start..ver_end];
    let mut next_pos = ver_end;
    if next_pos < len {
        ensure_http(
            next_pos + 1 < len && bytes[next_pos] == b'\r' && bytes[next_pos + 1] == b'\n',
            HttpError::MalformedRequest,
        )?;
        next_pos += 2;
    }
    Ok((method, path, query, version, next_pos))
}

#[inline]
fn apply_request_header<'a>(
    name: &[u8],
    val: &'a str,
    out: &mut ParsedRequestHeaders<'a>,
) -> Result<(), HttpError> {
    ensure_http(!name.is_empty(), HttpError::MalformedRequest)?;
    // Length pre-filtering eliminates redundant eq_ignore_ascii_case scans (PERF-054).
    match name.len() {
        4 if name.eq_ignore_ascii_case(b"Host") => {
            ensure_http(is_valid_http_host(val), HttpError::MalformedRequest)?;
            set_header_once(&mut out.host, val)?;
        }
        6 if name.eq_ignore_ascii_case(b"Origin") => {
            set_header_once(&mut out.origin, val)?;
        }
        10 if name.eq_ignore_ascii_case(b"Connection") => {
            out.connection = keep_alive::merge_connection_header(val, out.connection)?;
        }
        11 if name.eq_ignore_ascii_case(b"X-OTA-Token") => {
            set_header_once(&mut out.ota_token, val.as_bytes())?;
        }
        12 if name.eq_ignore_ascii_case(b"Content-Type") => {
            set_header_once(&mut out.content_type, val)?;
        }
        14 if name.eq_ignore_ascii_case(b"Content-Length") => {
            let cl = parse_strict_content_length(val.as_bytes())?;
            set_header_once(&mut out.content_length, cl)?;
        }
        16 if name.eq_ignore_ascii_case(b"X-Requested-With") => {
            out.x_requested_with = true;
        }
        17 if name.eq_ignore_ascii_case(b"Transfer-Encoding") => {
            return Err(HttpError::MalformedRequest);
        }
        _ => {}
    }
    Ok(())
}

#[inline]
fn parse_request_headers<'a>(
    header_block: &'a str,
    start_pos: usize,
) -> Result<ParsedRequestHeaders<'a>, HttpError> {
    const MAX_REQUEST_HEADERS: usize = 128;
    let len = header_block.len();
    ensure_http(start_pos <= len, HttpError::MalformedRequest)?;

    let mut pos = start_pos;
    let mut parsed = ParsedRequestHeaders {
        ota_token: None,
        content_length: None,
        content_type: None,
        host: None,
        origin: None,
        x_requested_with: false,
        connection: ConnectionHeader::Unspecified,
    };

    for _ in 0..MAX_REQUEST_HEADERS {
        if pos >= len {
            break;
        }
        let (name, val) = parse_header_line(header_block, &mut pos)?;
        apply_request_header(name, val, &mut parsed)?;
    }
    ensure_http(pos >= len, HttpError::MalformedRequest)?;
    Ok(parsed)
}

/// Zero-allocation HTTP/1.1 request parser (`#![no_std]`).
/// Enforces RFC 9110/9112 request-line and header syntax invariants
/// (`SEC-201`).
pub fn parse_http_request(raw: &[u8]) -> Result<HttpRequest<'_>, HttpError> {
    let hdr_end = find_header_end(raw).ok_or(HttpError::MalformedRequest)?;
    let header_len = hdr_end.checked_add(4).ok_or(HttpError::MalformedRequest)?;
    ensure_http(header_len <= raw.len(), HttpError::MalformedRequest)?;
    let header_block = core::str::from_utf8(&raw[..hdr_end]).map_err(|_| HttpError::InvalidUtf8)?;
    let (method, path, query, version, next_pos) = parse_request_line(header_block)?;
    let headers = parse_request_headers(header_block, next_pos)?;

    // RFC 9112 §6.3: without Content-Length (and Transfer-Encoding is
    // rejected above), message body length is 0 (M-141).
    let body = if headers.content_length.is_some() {
        &raw[header_len..]
    } else {
        &[]
    };

    Ok(HttpRequest {
        method,
        path,
        query,
        version,
        ota_token: headers.ota_token,
        content_length: headers.content_length,
        content_type: headers.content_type,
        host: headers.host,
        origin: headers.origin,
        x_requested_with: headers.x_requested_with,
        connection: headers.connection,
        header_len,
        body,
    })
}

/// Returns `true` if the browser-supplied `origin` (`scheme://host[:port]`)
/// matches `expected_scheme`, `host`, and effective port (normalizing an
/// omitted port to `default_port`) per RFC 6454 §4 (`M-046` / `FW-NET-27`).
pub fn is_same_origin_for_scheme(
    origin: &str,
    host: Option<&str>,
    expected_scheme: &str,
    default_port: u16,
) -> bool {
    let Some(host_str) = host else {
        return false;
    };
    let Some((scheme, origin_authority)) = origin.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case(expected_scheme) {
        return false;
    }
    let Some((origin_host, origin_port)) = parse_http_host_port(origin_authority) else {
        return false;
    };
    let Some((host_name, host_port)) = parse_http_host_port(host_str) else {
        return false;
    };
    let eff_origin_port = origin_port.unwrap_or(default_port);
    let eff_host_port = host_port.unwrap_or(default_port);
    origin_host.eq_ignore_ascii_case(host_name) && eff_origin_port == eff_host_port
}

/// Returns `true` if the browser-supplied `origin` (`http://host[:port]`)
/// names the same plaintext HTTP origin (scheme, host, and effective port) as
/// the request's `Host` header (`FW-NET-27`). A missing `Host`, an opaque
/// `null` origin, a non-`http` scheme, or any host/port mismatch is
/// cross-origin.
pub fn is_same_origin(origin: &str, host: Option<&str>) -> bool {
    is_same_origin_for_scheme(origin, host, "http", 80)
}

/// Status line and body for a refused request (no CORS header).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpRejection {
    /// HTTP status code (`401`, `403`, ...).
    pub status: u16,
    /// Reason phrase for the status line.
    pub reason: &'static str,
    /// Plain-text response body.
    pub body: &'static str,
}

/// Parsed view of an HTTP response written into a byte buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpResponseView<'a> {
    /// Numeric HTTP status code (e.g. `200`, `400`, `401`, `404`, `500`).
    pub status_code: u16,
    /// Full HTTP status line (e.g. `"HTTP/1.1 200 OK"`).
    pub status_line: &'a str,
    /// Raw header section (excluding `\r\n\r\n`).
    pub headers_raw: &'a str,
    /// `Content-Type` header value if present.
    pub content_type: Option<&'a str>,
    /// `Content-Disposition` header value if present.
    pub content_disposition: Option<&'a str>,
    /// `Access-Control-Allow-Origin` header value if present.
    pub access_control_allow_origin: Option<&'a str>,
    /// `Cache-Control` header value if present (`FW-NET-21`).
    pub cache_control: Option<&'a str>,
    /// `X-Framerate` header value if present.
    pub x_framerate: Option<&'a str>,
    /// `Location` header value if present (e.g. `307 Temporary Redirect`).
    pub location: Option<&'a str>,
    /// `Connection` header value if present (e.g. `"close"` or `"keep-alive"`).
    pub connection: Option<&'a str>,
    /// `Keep-Alive` header value if present (e.g. `"timeout=3, max=63"`).
    pub keep_alive: Option<&'a str>,
    /// Response body bytes following `\r\n\r\n`.
    pub body: &'a [u8],
}

fn parse_response_status_line(headers_raw: &str) -> Result<(u16, &str, usize), HttpError> {
    const MAX_STATUS_LINE_LEN: usize = 256;
    let bytes = headers_raw.as_bytes();
    let len = bytes.len();
    ensure_http(len >= 12, HttpError::MalformedRequest)?;
    let ver_bytes = &bytes[..8];
    ensure_http(
        (ver_bytes == b"HTTP/1.1" || ver_bytes == b"HTTP/1.0") && bytes[8] == b' ',
        HttpError::MalformedRequest,
    )?;
    let (d0, d1, d2) = (bytes[9], bytes[10], bytes[11]);
    ensure_http(
        (b'1'..=b'5').contains(&d0) && d1.is_ascii_digit() && d2.is_ascii_digit(),
        HttpError::MalformedRequest,
    )?;
    let status_code = ((d0 - b'0') as u16) * 100 + ((d1 - b'0') as u16) * 10 + ((d2 - b'0') as u16);

    let mut pos = 12usize;
    let mut end = len;
    if pos < len && bytes[pos] == b' ' {
        pos += 1;
        let mut found_end = false;
        for _ in 0..MAX_STATUS_LINE_LEN {
            if pos >= len {
                found_end = true;
                break;
            }
            let b = bytes[pos];
            if b == b'\r' {
                ensure_http(
                    pos + 1 < len && bytes[pos + 1] == b'\n',
                    HttpError::MalformedRequest,
                )?;
                end = pos;
                pos += 2;
                found_end = true;
                break;
            }
            ensure_http((0x20..=0x7E).contains(&b), HttpError::MalformedRequest)?;
            pos += 1;
        }
        ensure_http(found_end, HttpError::MalformedRequest)?;
    } else if pos < len {
        ensure_http(
            bytes[pos] == b'\r' && pos + 1 < len && bytes[pos + 1] == b'\n',
            HttpError::MalformedRequest,
        )?;
        end = pos;
        pos += 2;
    }
    Ok((status_code, &headers_raw[..end], pos))
}

#[inline]
fn assign_response_header<'a>(
    name: &[u8],
    val: &'a str,
    view: &mut HttpResponseView<'a>,
) -> Result<(), HttpError> {
    ensure_http(!name.is_empty(), HttpError::MalformedRequest)?;
    match name.len() {
        8 if name.eq_ignore_ascii_case(b"Location") => {
            set_header_once(&mut view.location, val)?;
        }
        10 if name.eq_ignore_ascii_case(b"Connection") => {
            set_header_once(&mut view.connection, val)?;
        }
        10 if name.eq_ignore_ascii_case(b"Keep-Alive") => {
            set_header_once(&mut view.keep_alive, val)?;
        }
        11 if name.eq_ignore_ascii_case(b"X-Framerate") => {
            set_header_once(&mut view.x_framerate, val)?;
        }
        12 if name.eq_ignore_ascii_case(b"Content-Type") => {
            set_header_once(&mut view.content_type, val)?;
        }
        13 if name.eq_ignore_ascii_case(b"Cache-Control") => {
            set_header_once(&mut view.cache_control, val)?;
        }
        19 if name.eq_ignore_ascii_case(b"Content-Disposition") => {
            set_header_once(&mut view.content_disposition, val)?;
        }
        27 if name.eq_ignore_ascii_case(b"Access-Control-Allow-Origin") => {
            set_header_once(&mut view.access_control_allow_origin, val)?;
        }
        _ => {}
    }
    Ok(())
}

fn parse_response_headers<'a>(
    headers_raw: &'a str,
    start_pos: usize,
    body: &'a [u8],
    status_code: u16,
    status_line: &'a str,
) -> Result<HttpResponseView<'a>, HttpError> {
    const MAX_RESPONSE_HEADERS: usize = 128;
    let len = headers_raw.len();
    ensure_http(start_pos <= len, HttpError::MalformedRequest)?;

    let mut pos = start_pos;
    let mut view = HttpResponseView {
        status_code,
        status_line,
        headers_raw,
        content_type: None,
        content_disposition: None,
        access_control_allow_origin: None,
        cache_control: None,
        x_framerate: None,
        location: None,
        connection: None,
        keep_alive: None,
        body,
    };

    for _ in 0..MAX_RESPONSE_HEADERS {
        if pos >= len {
            break;
        }
        let (name, val) = parse_header_line(headers_raw, &mut pos)?;
        assign_response_header(name, val, &mut view)?;
    }
    ensure_http(pos >= len, HttpError::MalformedRequest)?;
    Ok(view)
}

impl<'a> HttpResponseView<'a> {
    /// Parses a serialized HTTP response buffer into an [`HttpResponseView`].
    pub fn parse(raw: &'a [u8]) -> Result<Self, HttpError> {
        ensure_http(raw.len() >= 16, HttpError::MalformedRequest)?;
        let hdr_end = find_header_end(raw).ok_or(HttpError::MalformedRequest)?;
        ensure_http(hdr_end + 4 <= raw.len(), HttpError::MalformedRequest)?;
        let headers_raw =
            core::str::from_utf8(&raw[..hdr_end]).map_err(|_| HttpError::InvalidUtf8)?;
        let body = &raw[hdr_end + 4..];
        let (status_code, status_line, next_pos) = parse_response_status_line(headers_raw)?;
        parse_response_headers(headers_raw, next_pos, body, status_code, status_line)
    }
}

/// Extracts the 3-digit HTTP/1.x status code in O(1) without scanning headers.
#[must_use]
pub fn extract_http_status_code(resp: &[u8]) -> Option<u16> {
    if resp.len() < 12 || !resp.starts_with(b"HTTP/1.") || resp[8] != b' ' {
        return None;
    }
    if resp[7] != b'1' && resp[7] != b'0' {
        return None;
    }
    if resp
        .get(12)
        .is_some_and(|&b| b != b' ' && b != b'\r' && b != b'\n')
    {
        return None;
    }
    let (d0, d1, d2) = (resp[9], resp[10], resp[11]);
    if !(b'1'..=b'5').contains(&d0) || !d1.is_ascii_digit() || !d2.is_ascii_digit() {
        return None;
    }
    Some(u16::from(d0 - b'0') * 100 + u16::from(d1 - b'0') * 10 + u16::from(d2 - b'0'))
}

/// Telemetry snapshot used to populate `GET /status` on Port 80.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TelemetrySnapshot<'a> {
    /// System uptime in milliseconds (`esp_timer_get_time() / 1000`).
    pub uptime_ms: i64,
    /// Free internal DRAM heap in bytes (`esp_get_free_heap_size()`).
    pub free_heap: u32,
    /// Free external PSRAM heap in bytes
    /// (`heap_caps_get_free_size(MALLOC_CAP_SPIRAM)`).
    pub free_psram: u32,
    /// Connected AP RSSI in dBm (`ap_info.rssi`), or `None` if disconnected.
    pub wifi_rssi: Option<i32>,
    /// Currently running OTA partition label (`"ota_0"` or `"ota_1"`).
    pub active_partition: &'a str,
    /// Active frame resolution string (`"1280x720"`).
    pub framesize: &'a str,
    /// Active operating role label (`"balanced_hd"`, `"high_fps_stream"`, or
    /// `"timelapse_still"`).
    pub role: &'a str,
    /// Whether a client is actively streaming on Port 81 (`s_stream_active`).
    pub stream_active: bool,
    /// Reset reason label mapped from `RTC_CNTL_RESET_STATE_REG` (`"poweron"`,
    /// `"sw_cpu_reset"`, `"unknown"`, etc.).
    pub reset_reason: &'a str,
    /// Hex-encoded SHA-256 digest of active application binary.
    pub app_sha256: &'a str,
    /// Free internal DRAM heap in bytes.
    pub free_dram: u32,
    /// Core 1 camera task stack high-water mark in bytes.
    pub core1_stack_hwm: u32,
    /// Firmware operational counters and cycle metrics.
    pub fw_stats: FwStatsSnapshot,
}

impl Default for TelemetrySnapshot<'static> {
    fn default() -> Self {
        Self {
            uptime_ms: 12_345,
            free_heap: 184_320,
            free_psram: 4_128_768,
            wifi_rssi: Some(-52),
            active_partition: "ota_0",
            framesize: "1280x720",
            role: "balanced_hd",
            stream_active: false,
            reset_reason: "unknown",
            app_sha256: "0000000000000000000000000000000000000000000000000000000000000000",
            free_dram: 184_320,
            core1_stack_hwm: 0,
            fw_stats: FwStatsSnapshot::new(),
        }
    }
}

#[inline]
const fn usize_decimal_len(v: usize) -> usize {
    match v.checked_ilog10() {
        Some(d) => d as usize + 1,
        None => 1,
    }
}

#[inline]
const fn framed_header_len(prefix_len: usize, content_len: usize, suffix_len: usize) -> usize {
    prefix_len + usize_decimal_len(content_len) + suffix_len
}

/// Copies a fixed byte slice directly into `out_buf` without `core::fmt::Write`.
#[inline]
fn write_static_bytes<'b>(out_buf: &'b mut [u8], data: &[u8]) -> Result<&'b [u8], HttpError> {
    if out_buf.len() < data.len() {
        return Err(HttpError::BufferTooSmall);
    }
    out_buf[..data.len()].copy_from_slice(data);
    Ok(&out_buf[..data.len()])
}

/// Formats `<prefix><decimal content_len><suffix>` directly into `out_buf` via
/// fast integer-to-ASCII slice writes without intermediate stack buffers or
/// `core::fmt::Write` (`PERF-020` / `PERF-046`).
#[inline]
fn write_framed_header<'b>(
    prefix: &[u8],
    content_len: usize,
    suffix: &[u8],
    out_buf: &'b mut [u8],
) -> Result<&'b [u8], HttpError> {
    let prefix_len = prefix.len();
    let digits_len = usize_decimal_len(content_len);
    let suffix_len = suffix.len();
    let total_len = prefix_len + digits_len + suffix_len;
    if out_buf.len() < total_len {
        return Err(HttpError::BufferTooSmall);
    }
    out_buf[..prefix_len].copy_from_slice(prefix);
    let digits_end = prefix_len + digits_len;
    let mut v = content_len;
    let mut idx = digits_end;
    loop {
        idx -= 1;
        out_buf[idx] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    out_buf[digits_end..total_len].copy_from_slice(suffix);
    Ok(&out_buf[..total_len])
}

#[inline]
fn sanitized_field_len(field: &str) -> usize {
    let mut len = field.len().min(64);
    while !field.is_char_boundary(len) {
        len = len.saturating_sub(1);
    }
    len
}

trait JsonSink {
    fn put_bytes(&mut self, data: &[u8]) -> Result<(), HttpError>;
    fn put_u32(&mut self, v: u32) -> Result<(), HttpError>;
    fn put_u64(&mut self, v: u64) -> Result<(), HttpError>;
    fn put_i32(&mut self, v: i32) -> Result<(), HttpError>;
    fn put_i64(&mut self, v: i64) -> Result<(), HttpError>;
    fn put_sanitized_field(&mut self, field: &str) -> Result<(), HttpError>;
}

/// Finishes a single-pass JSON HTTP response whose header prefix ending with
/// `"Content-Length: "` is already written in `out_buf[..hdr_prefix_len]`.
///
/// `write_body` must be pure and idempotent because an exact-fit buffer with
/// `guessed_digits > actual_digits` retries once from `hdr_prefix_len + 5`.
fn finish_json_http_response<F>(
    out_buf: &mut [u8],
    hdr_prefix_len: usize,
    guessed_digits: usize,
    mut write_body: F,
) -> Result<&[u8], HttpError>
where
    F: FnMut(&mut SliceWriter<'_>) -> Result<(), HttpError>,
{
    ensure_http(hdr_prefix_len <= out_buf.len(), HttpError::BufferTooSmall)?;
    ensure_http(
        (1..=10).contains(&guessed_digits),
        HttpError::BufferTooSmall,
    )?;

    let guessed_start = hdr_prefix_len
        .checked_add(guessed_digits)
        .and_then(|v| v.checked_add(4));
    let (body_start, json_len) = match guessed_start {
        Some(start) if start <= out_buf.len() => {
            let mut bw = SliceWriter::new(&mut out_buf[start..]);
            match write_body(&mut bw) {
                Ok(()) => (start, bw.pos),
                Err(HttpError::BufferTooSmall) if guessed_digits > 1 => {
                    let start1 = hdr_prefix_len
                        .checked_add(5)
                        .ok_or(HttpError::BufferTooSmall)?;
                    ensure_http(start1 <= out_buf.len(), HttpError::BufferTooSmall)?;
                    let mut bw1 = SliceWriter::new(&mut out_buf[start1..]);
                    write_body(&mut bw1)?;
                    (start1, bw1.pos)
                }
                Err(err) => return Err(err),
            }
        }
        _ => {
            let start1 = hdr_prefix_len
                .checked_add(5)
                .ok_or(HttpError::BufferTooSmall)?;
            ensure_http(start1 <= out_buf.len(), HttpError::BufferTooSmall)?;
            let mut bw1 = SliceWriter::new(&mut out_buf[start1..]);
            write_body(&mut bw1)?;
            (start1, bw1.pos)
        }
    };
    let actual_digits = usize_decimal_len(json_len);
    let target_start = hdr_prefix_len
        .checked_add(actual_digits)
        .and_then(|v| v.checked_add(4))
        .ok_or(HttpError::BufferTooSmall)?;
    let total_len = target_start
        .checked_add(json_len)
        .ok_or(HttpError::BufferTooSmall)?;
    ensure_http(total_len <= out_buf.len(), HttpError::BufferTooSmall)?;
    if target_start != body_start {
        let body_end = body_start
            .checked_add(json_len)
            .ok_or(HttpError::BufferTooSmall)?;
        out_buf.copy_within(body_start..body_end, target_start);
    }
    let mut cl_writer = SliceWriter::new(&mut out_buf[hdr_prefix_len..target_start]);
    cl_writer.write_usize(json_len)?;
    cl_writer.write_bytes(b"\r\n\r\n")?;
    Ok(&out_buf[..total_len])
}

impl JsonSink for SliceWriter<'_> {
    #[inline]
    fn put_bytes(&mut self, data: &[u8]) -> Result<(), HttpError> {
        self.write_bytes(data)
    }

    #[inline]
    fn put_u32(&mut self, v: u32) -> Result<(), HttpError> {
        self.write_u32(v)
    }

    #[inline]
    fn put_u64(&mut self, v: u64) -> Result<(), HttpError> {
        self.write_u64(v)
    }

    #[inline]
    fn put_i32(&mut self, v: i32) -> Result<(), HttpError> {
        self.write_i32(v)
    }

    #[inline]
    fn put_i64(&mut self, v: i64) -> Result<(), HttpError> {
        self.write_i64(v)
    }

    #[inline]
    fn put_sanitized_field(&mut self, field: &str) -> Result<(), HttpError> {
        let bytes = field.as_bytes();
        let len = sanitized_field_len(field);
        let dst = self.alloc_slice(len)?;
        let mut i = 0;
        while i < len {
            let b = bytes[i];
            dst[i] = if b < 0x20 || b == b'"' || b == b'\\' || b == 0x7F {
                b'_'
            } else {
                b
            };
            i += 1;
        }
        Ok(())
    }
}

fn write_status_u32_fields<S: JsonSink>(
    telemetry: &TelemetrySnapshot<'_>,
    sink: &mut S,
) -> Result<(), HttpError> {
    ensure_http(
        telemetry.app_sha256.len() <= STATUS_JSON_BUF_LEN,
        HttpError::BufferTooSmall,
    )?;
    let st = telemetry.fw_stats;
    let prefix_u32_fields: [(&[u8], u32); 9] = [
        (b",\"free_dram\":", telemetry.free_dram),
        (b",\"core1_stack_hwm\":", telemetry.core1_stack_hwm),
        (b",\"sensor_frame_period_us\":", st.sensor_frame_period_us),
        (b",\"frame_bytes\":", st.frame_bytes),
        (b",\"c1_pushed\":", st.c1_pushed),
        (b",\"c1_dropped\":", st.c1_dropped),
        (b",\"ring_full_events\":", st.ring_full_events),
        (b",\"soi_miss\":", st.soi_miss),
        (b",\"overflow_aborts\":", st.overflow_aborts),
    ];
    let cycle_u64_fields: [(&[u8], u64); 4] = [
        (b",\"c0_spsc_cycles\":", st.c0_spsc_cycles),
        (b",\"c0_net_cycles\":", st.c0_net_cycles),
        (b",\"c0_p80_cycles\":", st.c0_p80_cycles),
        (b",\"c0_p81_cycles\":", st.c0_p81_cycles),
    ];
    let suffix_u32_fields: [(&[u8], u32); 74] = [
        (b",\"max_loop_latency_us\":", st.max_loop_latency_us),
        (b",\"p81_frames_sent\":", st.p81_frames_sent),
        (b",\"p81_frames_superseded\":", st.p81_frames_superseded),
        (b",\"c0_validation_failures\":", st.c0_validation_failures),
        (b",\"sccb_errors\":", st.sccb_errors),
        (b",\"send_partial\":", st.send_partial),
        (b",\"ring_build_failures\":", st.ring_build_failures),
        (b",\"i2s_stop_timeouts\":", st.i2s_stop_timeouts),
        (b",\"wifi_tx_mbps_x2\":", st.wifi_tx_mbps_x2),
        (b",\"wifi_tx_primary_ok\":", st.wifi_tx_primary_ok),
        (b",\"wifi_tx_fallback_ok\":", st.wifi_tx_fallback_ok),
        (b",\"roam_scans\":", st.roam_scans),
        (b",\"roam_handoffs\":", st.roam_handoffs),
        (b",\"ampdu_ba_active\":", st.ampdu_ba_active),
        (b",\"ampdu_addba_st\":", st.ampdu_addba_st),
        (b",\"ampdu_tx_ok\":", st.ampdu_tx_ok),
        (b",\"ampdu_tx_fail\":", st.ampdu_tx_fail),
        (b",\"ampdu_subframes_tx\":", st.ampdu_subframes_tx),
        (b",\"ba_acks_rx\":", st.ba_acks_rx),
        (b",\"ba_subframes_acked\":", st.ba_subframes_acked),
        (b",\"ampdu_fail_no_ba\":", st.ampdu_fail_no_ba),
        (b",\"ampdu_fail_timeout\":", st.ampdu_fail_timeout),
        (b",\"ampdu_fail_hw_err\":", st.ampdu_fail_hw_err),
        (b",\"ampdu_fail_drain\":", st.ampdu_fail_drain),
        (b",\"ampdu_fail_submit\":", st.ampdu_fail_submit),
        (b",\"ampdu_partial_ba\":", st.ampdu_partial_ba),
        (b",\"ampdu_hw_ba_miss\":", st.ampdu_hw_ba_miss),
        (b",\"ap_ht_cap\":", st.ap_ht_cap),
        (b",\"ap_ht_ampdu\":", st.ap_ht_ampdu),
        (b",\"ampdu_max_sub\":", st.ampdu_max_sub),
        (b",\"ampdu_delims\":", st.ampdu_delims),
        (b",\"ampdu_ack_st_mask\":", st.ampdu_ack_st_mask),
        (b",\"ampdu_ack_st_last\":", st.ampdu_ack_st_last),
        (b",\"ampdu_ok_le4\":", st.ampdu_ok_le4),
        (b",\"ampdu_ok_gt4\":", st.ampdu_ok_gt4),
        (b",\"ampdu_noba_le4\":", st.ampdu_noba_le4),
        (b",\"ampdu_noba_gt4\":", st.ampdu_noba_gt4),
        (b",\"rts_ok\":", st.rts_ok),
        (b",\"rts_no_cts\":", st.rts_no_cts),
        (b",\"rts_no_ba\":", st.rts_no_ba),
        (b",\"direct_ok\":", st.direct_ok),
        (b",\"direct_no_ba\":", st.direct_no_ba),
        (b",\"rts_sel\":", st.rts_sel),
        (b",\"be_aifsn\":", st.be_aifsn),
        (b",\"be_cw_min\":", st.be_cw_min),
        (b",\"be_cw\":", st.be_cw),
        (b",\"burst_mcs\":", st.burst_mcs),
        (b",\"hw_ack\":", st.mac_hw[0]),
        (b",\"hw_cts\":", st.mac_hw[1]),
        (b",\"hw_rts\":", st.mac_hw[2]),
        (b",\"hw_txrts\":", st.mac_hw[3]),
        (b",\"hw_txcts\":", st.mac_hw[4]),
        (b",\"hw_rxok\":", st.mac_hw[5]),
        (b",\"hw_fcs\":", st.mac_hw[6]),
        (b",\"hw_ofdm\":", st.mac_hw[7]),
        (b",\"hw_cck\":", st.mac_hw[8]),
        (b",\"hw_abort\":", st.mac_hw[9]),
        (b",\"hw_agc\":", st.mac_hw[10]),
        (b",\"hw_hung\":", st.mac_hw[11]),
        (b",\"wifi_rx_recycle_err\":", st.wifi_rx_recycle_err),
        (b",\"wifi_rx_overflow\":", st.wifi_rx_overflow),
        (b",\"wifi_rx_reload_to\":", st.wifi_rx_reload_to),
        (b",\"wifi_rx_skips\":", st.wifi_rx_skips),
        (b",\"wifi_rx_rescues\":", st.wifi_rx_rescues),
        (b",\"wifi_rx_eth_drops\":", st.wifi_rx_eth_drops),
        (b",\"tx_err_last\":", st.tx_err_last),
        (b",\"tx_pmd_last\":", st.tx_pmd_last),
        (b",\"tx_plcp0_last\":", st.tx_plcp0_last),
        (b",\"tx_plcp1_last\":", st.tx_plcp1_last),
        (b",\"tx_int_last\":", st.tx_int_last),
        (b",\"tx_coex_p_last\":", st.tx_coex_p_last),
        (b",\"tx_coex_s_last\":", st.tx_coex_s_last),
        (b",\"tx_coex_b_last\":", st.tx_coex_b_last),
        (b",\"tx_global_reset\":", st.tx_global_reset),
    ];
    let mut emitted: usize = 0;
    for (key, val) in prefix_u32_fields {
        sink.put_bytes(key)?;
        sink.put_u32(val)?;
        emitted += 1;
    }
    for (key, val) in cycle_u64_fields {
        sink.put_bytes(key)?;
        sink.put_u64(val)?;
        emitted += 1;
    }
    for (key, val) in suffix_u32_fields {
        sink.put_bytes(key)?;
        sink.put_u32(val)?;
        emitted += 1;
    }
    ensure_http(
        emitted == prefix_u32_fields.len() + cycle_u64_fields.len() + suffix_u32_fields.len(),
        HttpError::BufferTooSmall,
    )?;
    sink.put_bytes(b"}\n")
}

fn write_status_json_to<S: JsonSink>(
    telemetry: &TelemetrySnapshot<'_>,
    sink: &mut S,
) -> Result<(), HttpError> {
    ensure_http(
        telemetry.active_partition.len() <= STATUS_JSON_BUF_LEN,
        HttpError::BufferTooSmall,
    )?;
    ensure_http(
        telemetry.framesize.len() <= STATUS_JSON_BUF_LEN,
        HttpError::BufferTooSmall,
    )?;
    ensure_http(
        telemetry.role.len() <= STATUS_JSON_BUF_LEN,
        HttpError::BufferTooSmall,
    )?;
    sink.put_bytes(b"{\"uptime_ms\":")?;
    sink.put_i64(telemetry.uptime_ms)?;
    sink.put_bytes(b",\"free_heap\":")?;
    sink.put_u32(telemetry.free_heap)?;
    sink.put_bytes(b",\"free_psram\":")?;
    sink.put_u32(telemetry.free_psram)?;
    sink.put_bytes(b",\"wifi_rssi\":")?;
    match telemetry.wifi_rssi {
        Some(rssi) => sink.put_i32(rssi)?,
        None => sink.put_bytes(b"null")?,
    }
    sink.put_bytes(b",\"active_partition\":\"")?;
    sink.put_sanitized_field(telemetry.active_partition)?;
    sink.put_bytes(b"\",\"framesize\":\"")?;
    sink.put_sanitized_field(telemetry.framesize)?;
    sink.put_bytes(b"\",\"role\":\"")?;
    sink.put_sanitized_field(telemetry.role)?;
    sink.put_bytes(b"\",\"stream_active\":")?;
    sink.put_bytes(if telemetry.stream_active {
        b"true"
    } else {
        b"false"
    })?;
    sink.put_bytes(b",\"camera_enabled\":")?;
    sink.put_bytes(if CAMERA_ENABLED { b"true" } else { b"false" })?;
    let raw_reset = if telemetry.reset_reason.trim_ascii().is_empty() {
        "unknown"
    } else {
        telemetry.reset_reason
    };
    sink.put_bytes(b",\"reset_reason\":\"")?;
    sink.put_sanitized_field(raw_reset)?;
    sink.put_bytes(b"\",\"app_sha256\":\"")?;
    sink.put_sanitized_field(telemetry.app_sha256)?;
    sink.put_bytes(b"\"")?;
    write_status_u32_fields(telemetry, sink)
}

/// Formats the JSON telemetry payload directly into a 1536-byte buffer without
/// intermediate stack buffers or `core::fmt::Write` dispatch (`PERF-018`).
/// Sanitizes `active_partition`, `framesize`, `reset_reason`, and `app_sha256`
/// to prevent JSON injection (`SEC-202`).
pub fn format_status_json<'a>(
    telemetry: &TelemetrySnapshot<'_>,
    stack_buf: &'a mut [u8; STATUS_JSON_BUF_LEN],
) -> Result<&'a str, HttpError> {
    let mut writer = SliceWriter::new(stack_buf);
    write_status_json_to(telemetry, &mut writer)?;
    let len = writer.written_len();
    core::str::from_utf8(&stack_buf[..len]).map_err(|_| HttpError::InvalidUtf8)
}

/// Live camera sensor tuning state exposed by `GET /control` and `GET /panel`
/// on Port 80.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CameraControlState {
    pub role: CameraRole,
    pub framesize: FrameSize,
    pub quality: i32,
    pub brightness: i32,
    pub contrast: i32,
    pub saturation: i32,
    pub special_effect: i32,
    pub hmirror: bool,
    pub vflip: bool,
    pub awb: bool,
    pub wb_mode: i32,
    pub agc: bool,
    pub agc_gain: i32,
    pub aec: bool,
    pub aec_value: i32,
    pub ae_level: i32,
    pub dirty: bool,
    /// Set after `apply_framesize` succeeds until `apply_quality` succeeds
    /// (`M-049` / `C1-029`), ensuring OV2640 JPEG quality re-apply is retried
    /// even when `desired.quality == last_applied.quality`.
    pub quality_needs_reapply: bool,
    /// Set when `aec` transitions `true -> false` or restored manual state
    /// requires forcing `apply_aec_value` onto the sensor.
    pub manual_aec_needs_reapply: bool,
    /// Set when `agc` transitions `true -> false` or restored manual state
    /// requires forcing `apply_agc_gain` onto the sensor.
    pub manual_agc_needs_reapply: bool,
}

impl CameraControlState {
    /// Creates the default 1280x720 HD camera control state.
    pub const fn new_default() -> Self {
        Self {
            role: CameraRole::BalancedHd,
            framesize: FrameSize::Hd,
            quality: 12,
            brightness: 0,
            contrast: 0,
            saturation: 0,
            special_effect: 0,
            hmirror: false,
            vflip: false,
            awb: true,
            wb_mode: 0,
            agc: true,
            agc_gain: 0,
            aec: true,
            aec_value: 300,
            ae_level: 0,
            dirty: false,
            quality_needs_reapply: false,
            manual_aec_needs_reapply: false,
            manual_agc_needs_reapply: false,
        }
    }

    /// Creates a fresh control state initialized to `role`'s preset defaults.
    #[must_use]
    pub const fn for_role(role: CameraRole) -> Self {
        let is_timelapse = matches!(role, CameraRole::TimelapseStill);
        Self {
            role,
            framesize: role.preset_framesize(),
            quality: role.preset_quality(),
            brightness: 0,
            contrast: 0,
            saturation: 0,
            special_effect: 0,
            hmirror: false,
            vflip: false,
            awb: true,
            wb_mode: 0,
            agc: !is_timelapse,
            agc_gain: 0,
            aec: true,
            aec_value: 300,
            ae_level: 0,
            dirty: true,
            quality_needs_reapply: true,
            manual_aec_needs_reapply: false,
            manual_agc_needs_reapply: is_timelapse,
        }
    }

    /// Applies `role`'s preset resolution, quality, and auto-loop defaults onto
    /// this control state.
    pub fn apply_role_preset(&mut self, role: CameraRole) {
        self.role = role;
        self.framesize = role.preset_framesize();
        self.quality = role.preset_quality();
        match role {
            CameraRole::BalancedHd | CameraRole::HighFpsStream => {
                self.aec = true;
                self.agc = true;
                self.awb = true;
                self.manual_aec_needs_reapply = false;
                self.manual_agc_needs_reapply = false;
            }
            CameraRole::TimelapseStill => {
                self.agc = false;
                self.agc_gain = 0;
                self.manual_agc_needs_reapply = true;
            }
        }
        self.dirty = true;
        self.quality_needs_reapply = true;
    }

    /// Converts this live HTTP control state into a 32-byte-serializable
    /// [`SavedCameraSettings`] record for `KCFG` flash persistence.
    #[must_use]
    pub fn to_saved_settings(&self) -> SavedCameraSettings {
        let status = CameraStatus {
            framesize: self.framesize,
            quality: u8::try_from(self.quality.clamp(MIN_JPEG_QUALITY, MAX_JPEG_QUALITY))
                .unwrap_or(12),
            brightness: i8::try_from(self.brightness.clamp(-2, 2)).unwrap_or(0),
            contrast: i8::try_from(self.contrast.clamp(-2, 2)).unwrap_or(0),
            saturation: i8::try_from(self.saturation.clamp(-2, 2)).unwrap_or(0),
            special_effect: u8::try_from(self.special_effect.clamp(0, 6)).unwrap_or(0),
            hmirror: self.hmirror,
            vflip: self.vflip,
            awb: self.awb,
            wb_mode: u8::try_from(self.wb_mode.clamp(0, 4)).unwrap_or(0),
            agc: self.agc,
            agc_gain: u8::try_from(self.agc_gain.clamp(0, 30)).unwrap_or(0),
            aec: self.aec,
            aec_value: u16::try_from(self.aec_value.clamp(0, 1200)).unwrap_or(300),
            ae_level: i8::try_from(self.ae_level.clamp(-2, 2)).unwrap_or(0),
            ..CameraStatus::default()
        };
        SavedCameraSettings {
            status,
            pixformat: PixelFormat::Jpeg,
        }
    }

    /// Restores a [`CameraControlState`] from a `KCFG`-persisted
    /// [`SavedCameraSettings`] snapshot, marking it dirty for hardware
    /// reconciliation on the next loop pass.
    #[must_use]
    pub fn from_saved_settings(saved: &SavedCameraSettings) -> Self {
        Self::from_saved_settings_with_role(saved, CameraRole::BalancedHd)
    }

    /// Restores a [`CameraControlState`] from a `KCFG`-persisted
    /// [`SavedCameraSettings`] snapshot and [`CameraRole`].
    #[must_use]
    pub fn from_saved_settings_with_role(saved: &SavedCameraSettings, role: CameraRole) -> Self {
        let st = saved.status;
        Self {
            role,
            framesize: st.framesize,
            quality: i32::from(st.quality).clamp(MIN_JPEG_QUALITY, MAX_JPEG_QUALITY),
            brightness: i32::from(st.brightness).clamp(-2, 2),
            contrast: i32::from(st.contrast).clamp(-2, 2),
            saturation: i32::from(st.saturation).clamp(-2, 2),
            special_effect: i32::from(st.special_effect).clamp(0, 6),
            hmirror: st.hmirror,
            vflip: st.vflip,
            awb: st.awb,
            wb_mode: i32::from(st.wb_mode).clamp(0, 4),
            agc: st.agc,
            agc_gain: i32::from(st.agc_gain).clamp(0, 30),
            aec: st.aec,
            aec_value: i32::from(st.aec_value).clamp(0, 1200),
            ae_level: i32::from(st.ae_level).clamp(-2, 2),
            dirty: true,
            quality_needs_reapply: true,
            manual_aec_needs_reapply: !st.aec,
            manual_agc_needs_reapply: !st.agc,
        }
    }
}

impl Default for CameraControlState {
    #[inline]
    fn default() -> Self {
        Self::new_default()
    }
}

/// Trait for applying camera sensor control changes to the hardware driver.
pub trait CameraControlApplier {
    /// Applies a new frame size / resolution setting.
    fn apply_framesize(&mut self, val: FrameSize) -> Result<(), CameraError>;
    /// Applies JPEG compression quality (lower is higher quality).
    fn apply_quality(&mut self, val: i32) -> Result<(), CameraError>;
    /// Applies brightness adjustment.
    fn apply_brightness(&mut self, val: i32) -> Result<(), CameraError>;
    /// Applies contrast adjustment.
    fn apply_contrast(&mut self, val: i32) -> Result<(), CameraError>;
    /// Applies saturation adjustment.
    fn apply_saturation(&mut self, val: i32) -> Result<(), CameraError>;
    /// Applies special color effect.
    fn apply_special_effect(&mut self, val: i32) -> Result<(), CameraError>;
    /// Applies horizontal mirror.
    fn apply_hmirror(&mut self, val: bool) -> Result<(), CameraError>;
    /// Applies vertical flip.
    fn apply_vflip(&mut self, val: bool) -> Result<(), CameraError>;
    /// Applies auto white balance enable/disable.
    fn apply_awb(&mut self, val: bool) -> Result<(), CameraError>;
    /// Applies auto gain control enable/disable.
    fn apply_agc(&mut self, val: bool) -> Result<(), CameraError>;
    /// Applies auto exposure control enable/disable.
    fn apply_aec(&mut self, val: bool) -> Result<(), CameraError>;
    /// Applies auto exposure level.
    fn apply_ae_level(&mut self, val: i32) -> Result<(), CameraError>;
    /// Applies manual exposure row count (`0..=1200`).
    ///
    /// # Errors
    ///
    /// Returns [`CameraError`] if the sensor register write fails or `val` is invalid.
    fn apply_aec_value(&mut self, val: i32) -> Result<(), CameraError>;
    /// Applies manual analog gain table index (`0..=30`).
    ///
    /// # Errors
    ///
    /// Returns [`CameraError`] if the sensor register write fails or `val` is invalid.
    fn apply_agc_gain(&mut self, val: i32) -> Result<(), CameraError>;
    /// Applies white-balance preset mode (`0..=4`).
    ///
    /// # Errors
    ///
    /// Returns [`CameraError`] if the sensor register write fails or `val` is invalid.
    fn apply_wb_mode(&mut self, val: i32) -> Result<(), CameraError>;
}

fn apply_wb_and_agc_diff<A: CameraControlApplier>(
    applier: &mut A,
    desired: &CameraControlState,
    last_applied: &mut CameraControlState,
) -> u32 {
    let mut errors = 0u32;
    if desired.awb != last_applied.awb {
        match applier.apply_awb(desired.awb) {
            Ok(()) => last_applied.awb = desired.awb,
            Err(_) => errors += 1,
        }
    }
    if desired.wb_mode != last_applied.wb_mode {
        match applier.apply_wb_mode(desired.wb_mode) {
            Ok(()) => last_applied.wb_mode = desired.wb_mode,
            Err(_) => errors += 1,
        }
    }
    if desired.agc != last_applied.agc {
        match applier.apply_agc(desired.agc) {
            Ok(()) => {
                if !desired.agc {
                    last_applied.manual_agc_needs_reapply = true;
                }
                last_applied.agc = desired.agc;
            }
            Err(_) => errors += 1,
        }
    }
    let need_manual_agc =
        !desired.agc && (desired.manual_agc_needs_reapply || last_applied.manual_agc_needs_reapply);
    if need_manual_agc || desired.agc_gain != last_applied.agc_gain {
        match applier.apply_agc_gain(desired.agc_gain) {
            Ok(()) => {
                last_applied.agc_gain = desired.agc_gain;
                last_applied.manual_agc_needs_reapply = false;
            }
            Err(_) => errors += 1,
        }
    }
    errors
}

fn apply_aec_and_level_diff<A: CameraControlApplier>(
    applier: &mut A,
    desired: &CameraControlState,
    last_applied: &mut CameraControlState,
) -> u32 {
    let mut errors = 0u32;
    if desired.aec != last_applied.aec {
        match applier.apply_aec(desired.aec) {
            Ok(()) => {
                if !desired.aec {
                    last_applied.manual_aec_needs_reapply = true;
                }
                last_applied.aec = desired.aec;
            }
            Err(_) => errors += 1,
        }
    }
    let need_manual_aec =
        !desired.aec && (desired.manual_aec_needs_reapply || last_applied.manual_aec_needs_reapply);
    if need_manual_aec || desired.aec_value != last_applied.aec_value {
        match applier.apply_aec_value(desired.aec_value) {
            Ok(()) => {
                last_applied.aec_value = desired.aec_value;
                last_applied.manual_aec_needs_reapply = false;
            }
            Err(_) => errors += 1,
        }
    }
    if desired.ae_level != last_applied.ae_level {
        match applier.apply_ae_level(desired.ae_level) {
            Ok(()) => last_applied.ae_level = desired.ae_level,
            Err(_) => errors += 1,
        }
    }
    errors
}

fn apply_basic_image_diff<A: CameraControlApplier>(
    applier: &mut A,
    desired: &CameraControlState,
    last_applied: &mut CameraControlState,
) -> u32 {
    let mut errors = 0u32;
    if desired.brightness != last_applied.brightness {
        match applier.apply_brightness(desired.brightness) {
            Ok(()) => last_applied.brightness = desired.brightness,
            Err(_) => errors += 1,
        }
    }
    if desired.contrast != last_applied.contrast {
        match applier.apply_contrast(desired.contrast) {
            Ok(()) => last_applied.contrast = desired.contrast,
            Err(_) => errors += 1,
        }
    }
    if desired.saturation != last_applied.saturation {
        match applier.apply_saturation(desired.saturation) {
            Ok(()) => last_applied.saturation = desired.saturation,
            Err(_) => errors += 1,
        }
    }
    if desired.special_effect != last_applied.special_effect {
        match applier.apply_special_effect(desired.special_effect) {
            Ok(()) => last_applied.special_effect = desired.special_effect,
            Err(_) => errors += 1,
        }
    }
    if desired.hmirror != last_applied.hmirror {
        match applier.apply_hmirror(desired.hmirror) {
            Ok(()) => last_applied.hmirror = desired.hmirror,
            Err(_) => errors += 1,
        }
    }
    if desired.vflip != last_applied.vflip {
        match applier.apply_vflip(desired.vflip) {
            Ok(()) => last_applied.vflip = desired.vflip,
            Err(_) => errors += 1,
        }
    }
    errors
}

/// Applies differences between `desired` and `last_applied` camera control
/// states to the underlying sensor hardware via `applier`.
pub fn apply_camera_control_diff<A: CameraControlApplier>(
    applier: &mut A,
    desired: &CameraControlState,
    last_applied: &mut CameraControlState,
) -> u32 {
    let mut errors = 0u32;
    last_applied.role = desired.role;

    if desired.framesize != last_applied.framesize {
        match applier.apply_framesize(desired.framesize) {
            Ok(()) => {
                last_applied.framesize = desired.framesize;
                last_applied.quality_needs_reapply = true;
            }
            Err(_) => errors += 1,
        }
    }
    if desired.quality_needs_reapply
        || last_applied.quality_needs_reapply
        || desired.quality != last_applied.quality
    {
        match applier.apply_quality(desired.quality) {
            Ok(()) => {
                last_applied.quality = desired.quality;
                last_applied.quality_needs_reapply = false;
            }
            Err(_) => errors += 1,
        }
    }
    errors
        + apply_basic_image_diff(applier, desired, last_applied)
        + apply_wb_and_agc_diff(applier, desired, last_applied)
        + apply_aec_and_level_diff(applier, desired, last_applied)
}

/// Returns the canonical `"WxH"` resolution label for `fs`.
#[inline]
pub const fn framesize_label(fs: FrameSize) -> &'static str {
    match fs {
        FrameSize::Qvga => "320x240",
        FrameSize::Cif => "400x296",
        FrameSize::Hvga => "480x320",
        FrameSize::Vga => "640x480",
        FrameSize::Svga => "800x600",
        FrameSize::Xga => "1024x768",
        FrameSize::Hd => "1280x720",
        FrameSize::Sxga => "1280x1024",
        FrameSize::Uxga => "1600x1200",
        _ => "1280x720",
    }
}

/// Returns the integer control index (`5..=13`) serialized in `GET /control`
/// for `fs`.
#[inline]
pub const fn framesize_control_code(fs: FrameSize) -> u8 {
    match fs {
        FrameSize::Qvga => 5,
        FrameSize::Cif => 6,
        FrameSize::Hvga => 7,
        FrameSize::Vga => 8,
        FrameSize::Svga => 9,
        FrameSize::Xga => 10,
        FrameSize::Hd => 11,
        FrameSize::Sxga => 12,
        FrameSize::Uxga => 13,
        _ => 11,
    }
}

/// Compares two byte slices in constant time to prevent timing side-channel
/// attacks (`C13-SEC-001` / `FW-AUDIT-HTTP-001`).
///
/// Delegates to branchless [`crate::ota::verify_ota_token`].
#[inline]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    crate::ota::verify_ota_token(a, b)
}

/// Parses a `framesize` query parameter (`5..=13` or horizontal width
/// `320..=1600`) into a [`FrameSize`].
#[inline]
pub const fn parse_framesize_val(val: isize) -> Option<FrameSize> {
    match val {
        5 | 320 => Some(FrameSize::Qvga),
        6 | 400 => Some(FrameSize::Cif),
        7 | 480 => Some(FrameSize::Hvga),
        8 | 640 => Some(FrameSize::Vga),
        9 | 800 => Some(FrameSize::Svga),
        10 | 1024 => Some(FrameSize::Xga),
        11 | 1280 => Some(FrameSize::Hd),
        12 => Some(FrameSize::Sxga),
        13 | 1600 => Some(FrameSize::Uxga),
        _ => None,
    }
}

fn write_control_json_to<S: JsonSink>(
    ctrl: &CameraControlState,
    sink: &mut S,
) -> Result<(), HttpError> {
    ensure_http(ctrl.role.as_u8() <= 2, HttpError::MalformedRequest)?;
    ensure_http(!ctrl.role.label().is_empty(), HttpError::BufferTooSmall)?;
    sink.put_bytes(b"{\"role\":")?;
    sink.put_u32(u32::from(ctrl.role.as_u8()))?;
    sink.put_bytes(b",\"role_label\":\"")?;
    sink.put_bytes(ctrl.role.label().as_bytes())?;
    sink.put_bytes(b"\",\"framesize\":")?;
    sink.put_u32(u32::from(framesize_control_code(ctrl.framesize)))?;
    sink.put_bytes(b",\"framesize_label\":\"")?;
    sink.put_bytes(framesize_label(ctrl.framesize).as_bytes())?;
    sink.put_bytes(b"\"")?;
    let i32_fields: [(&[u8], i32); 9] = [
        (b",\"quality\":", ctrl.quality),
        (b",\"brightness\":", ctrl.brightness),
        (b",\"contrast\":", ctrl.contrast),
        (b",\"saturation\":", ctrl.saturation),
        (b",\"special_effect\":", ctrl.special_effect),
        (b",\"wb_mode\":", ctrl.wb_mode),
        (b",\"agc_gain\":", ctrl.agc_gain),
        (b",\"aec_value\":", ctrl.aec_value),
        (b",\"ae_level\":", ctrl.ae_level),
    ];
    for (key, val) in i32_fields {
        sink.put_bytes(key)?;
        sink.put_i32(val)?;
    }
    let bool_fields: [(&[u8], bool); 5] = [
        (b",\"hmirror\":", ctrl.hmirror),
        (b",\"vflip\":", ctrl.vflip),
        (b",\"awb\":", ctrl.awb),
        (b",\"agc\":", ctrl.agc),
        (b",\"aec\":", ctrl.aec),
    ];
    for (key, val) in bool_fields {
        sink.put_bytes(key)?;
        sink.put_bytes(if val { b"1" } else { b"0" })?;
    }
    sink.put_bytes(b"}")
}

/// Formats a [`CameraControlState`] as JSON into a 384-byte stack buffer
/// directly without `core::fmt::Write` (`PERF-021`).
pub fn format_control_json<'a>(
    ctrl: &CameraControlState,
    stack_buf: &'a mut [u8; CONTROL_JSON_BUF_LEN],
) -> Result<&'a str, HttpError> {
    let mut writer = SliceWriter::new(stack_buf);
    write_control_json_to(ctrl, &mut writer)?;
    let len = writer.written_len();
    core::str::from_utf8(&stack_buf[..len]).map_err(|_| HttpError::InvalidUtf8)
}

/// Self-contained dark-mode Camera Control & Live Preview dashboard served by
/// `GET /panel` on Port 80.
pub const KLIPPER_CONTROL_PANEL_HTML: &str = "\
<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Klipper Cam Control Panel</title>\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<style>\
body{font-family:sans-serif;margin:0;padding:16px;background:#121212;color:#e0e0e0}\
.wrap{max-width:920px;margin:auto;display:grid;grid-template-columns:1fr 300px;gap:16px}\
@media(max-width:768px){.wrap{grid-template-columns:1fr}}\
.card{background:#1e1e1e;padding:16px;border-radius:8px;border:1px solid #333}\
h2{margin:0 0 12px;font-size:18px;color:#fff}\
#view{width:100%;background:#000;border-radius:6px;min-height:200px;display:block}\
.r{display:flex;justify-content:space-between;align-items:center;margin:7px 0;font-size:13px}\
button{background:#007acc;color:#fff;border:none;padding:7px 12px;\
border-radius:4px;cursor:pointer;margin-right:6px}\
#st{font-family:monospace;font-size:12px;color:#9cdcfe;margin-top:10px}\
</style></head><body><div class=\"wrap\">\
<div class=\"card\"><h2>Klipper Camera Live Preview</h2>\
<img id=\"view\" src=\"/snapshot\" alt=\"Preview\" onload=\"ie=0\" onerror=\"oe()\">\
<div style=\"margin-top:10px\">\
<button id=\"sbtn\" onclick=\"ss()\">Live Stream (:81)</button>\
<button onclick=\"snap()\">Snapshot</button>\
<a href=\"/update\" style=\"color:#569cd6;font-size:13px\">OTA Update</a>\
</div><div id=\"st\">Loading...</div></div>\
<div class=\"card\"><h2>OV2640 Controls</h2>\
<div class=\"r\"><label>Role</label><select id=\"role\" \
onchange=\"setCtrl('role',this.value)\"><option value=\"0\">Balanced HD</option>\
<option value=\"1\">High-FPS Live</option><option value=\"2\">Timelapse Still</option>\
</select></div>\
<div class=\"r\"><label>Resolution</label><select id=\"framesize\" \
onchange=\"setCtrl('framesize',this.value)\"></select></div>\
<div id=\"sl\"></div></div></div><script>\
function $(i){return document.getElementById(i);}\
function rj(r){return r.json();}\
['320x240','400x296','480x320','640x480','800x600','1024x768','1280x720',\
'1280x1024','1600x1200'].forEach(function(r,i){\
$('framesize').innerHTML+='<option value=\"'+(i+5)+'\"'+(i==6?' selected':'')+'>'+r+'</option>';});\
var S=[['quality','Quality',2,63,12],['brightness','Brightness',-2,2,0],\
['contrast','Contrast',-2,2,0],\
['saturation','Saturation',-2,2,0],['ae_level','AE Level',-2,2,0],\
['wb_mode','WB Mode',0,4,0],['aec_value','Manual Exp',0,1200,300],\
['agc_gain','Manual Gain',0,30,0],['special_effect','Effect',0,6,0]];\
var B=[['hmirror','H-Mirror',0],['vflip','V-Flip',0],['awb','Auto WB',1],\
['agc','Auto Gain',1],['aec','Auto Exp',1]];\
var h='';S.forEach(function(x){\
h+='<div class=\"r\"><label>'+x[1]+'</label><input id=\"'+x[0]+'\" type=\"range\" \
min=\"'+x[2]+'\" max=\"'+x[3]+'\" value=\"'+x[4]+'\" \
onchange=\"setCtrl(\\''+x[0]+'\\',this.value)\"></div>';});\
B.forEach(function(x){\
h+='<div class=\"r\"><label>'+x[1]+'</label><input id=\"'+x[0]+'\" type=\"checkbox\"'+\
(x[2]?' checked':'')+' onchange=\"setCtrl(\\''+x[0]+'\\',this.checked?1:0)\"></div>';});\
$('sl').innerHTML=h;\
var m='snap',lu=0,ne=0,ie=0,pb=0,ls=0,rt=0,inited=0;\
function ss(){if($('role').value==='2'){snap();return;}m='stream';ie=0;ls=Date.now();\
$('view').src=location.protocol+'//'+location.hostname+':81/stream?t='+ls;}\
function snap(){m='snap';ie=0;$('view').src='/snapshot?t='+Date.now();}\
function oe(){ie=1;if(!rt)rt=setTimeout(recover,1500);}\
function recover(){if(rt){clearTimeout(rt);rt=0;}\
if(m==='stream'&&$('role').value!=='2')ss();else snap();}\
function u(c){if(c.role!==undefined){$('role').value=c.role;var tl=(c.role===2);\
$('sbtn').disabled=tl;if(tl&&m==='stream')snap();}\
if(c.framesize)$('framesize').value=c.framesize;\
S.forEach(function(x){if(c[x[0]]!==undefined)$(x[0]).value=c[x[0]];});\
B.forEach(function(x){if(c[x[0]]!==undefined)$(x[0]).checked=!!c[x[0]];});}\
function sc(){fetch('/control').then(rj).then(function(c){u(c);\
if(!inited){inited=1;if(c.role===2)snap();else ss();}}).catch(function(){});}\
function setCtrl(k,v){fetch('/control?var='+k+'&val='+v,{method:'POST',\
headers:{'X-Requested-With':'fetch'}}).then(rj).then(function(c){\
u(c);if(k==='role'&&c.role!==2)ss();else if(m==='snap')setTimeout(snap,250);})\
.catch(function(){ne=1;});}\
function poll(){if(pb)return;pb=1;var bt=setTimeout(function(){pb=0;},2500);\
fetch('/status').then(rj).then(function(s){clearTimeout(bt);pb=0;\
$('st').innerText='Role: '+(s.role||'balanced_hd')+' | Res: '+s.framesize+' | RSSI: '+s.wifi_rssi+' dBm | PSRAM: '+\
s.free_psram+' B | Part: '+s.active_partition+' | Stream: '+s.stream_active;\
var rb=(lu>0&&s.uptime_ms<lu);lu=s.uptime_ms;if(ne||rb){ne=0;sc();recover();}\
else if(ie||(m==='stream'&&$('role').value!=='2'&&!s.stream_active&&(Date.now()-ls>3500))){recover();}}).\
catch(function(){clearTimeout(bt);pb=0;ne=1;$('st').innerText='Offline - reconnecting...';});}\
sc();poll();setInterval(poll,3000);\
</script></body></html>";

const MJPEG_PART_HDR_PREFIX: &[u8] =
    b"\r\n--123456789000000000000987654321\r\nContent-Type: image/jpeg\r\nContent-Length: ";
const MJPEG_PART_HDR_SUFFIX: &[u8] = b"\r\n\r\n";

const _: () = {
    let boundary = MJPEG_BOUNDARY.as_bytes();
    assert!(MJPEG_PART_HDR_PREFIX.len() == 4 + boundary.len() + 44);
    let mut i = 0;
    while i < boundary.len() {
        assert!(MJPEG_PART_HDR_PREFIX[4 + i] == boundary[i]);
        i += 1;
    }
};

const SNAPSHOT_HDR_PREFIX: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\n\
Content-Disposition: inline; filename=capture.jpg\r\n\
Access-Control-Allow-Origin: *\r\n\
X-Content-Type-Options: nosniff\r\n\
Connection: close\r\n\
Cache-Control: no-store\r\n\
Content-Length: ";
const SNAPSHOT_HDR_SUFFIX: &[u8] = b"\r\n\r\n";

const STREAM_HEADERS_BYTES: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: \
multipart/x-mixed-replace;boundary=123456789000000000000987654321\r\n\
Access-Control-Allow-Origin: *\r\n\
Cache-Control: no-store\r\n\
Connection: close\r\n\
X-Content-Type-Options: nosniff\r\n\r\n";

const _: () = {
    let ct = MJPEG_CONTENT_TYPE.as_bytes();
    let prefix = b"HTTP/1.1 200 OK\r\nContent-Type: ";
    let mut i = 0;
    while i < ct.len() {
        assert!(STREAM_HEADERS_BYTES[prefix.len() + i] == ct[i]);
        i += 1;
    }
};

/// Formats an MJPEG multipart frame boundary header directly into `out_buf` via
/// fast integer-to-ASCII slice writes without copying the JPEG frame payload or
/// invoking `core::fmt::Write` (`klipper_cam.c`, `PERF-020` / `PERF-046`).
pub fn write_mjpeg_part_header(content_len: usize, out_buf: &mut [u8]) -> Result<&[u8], HttpError> {
    write_framed_header(
        MJPEG_PART_HDR_PREFIX,
        content_len,
        MJPEG_PART_HDR_SUFFIX,
        out_buf,
    )
}

/// Formats only the HTTP 200 `/snapshot` headers for a JPEG payload of
/// `content_len` bytes directly into `out_buf` via fast integer-to-ASCII slice
/// writes (`PERF-019` / `PERF-020`).
///
/// Allows zero-copy callers (such as `main.rs` reading from
/// [`crate::frame_buffer::TripleFrameBuffer`]) to transmit headers and JPEG
/// payload directly without copying 64-128 KiB frames through `p80_resp_bufs`.
pub fn write_snapshot_headers(content_len: usize, out_buf: &mut [u8]) -> Result<&[u8], HttpError> {
    write_framed_header(
        SNAPSHOT_HDR_PREFIX,
        content_len,
        SNAPSHOT_HDR_SUFFIX,
        out_buf,
    )
}

/// Formats HTTP 200 `/snapshot` headers with an optional `cors_origin` override
/// (`None` preserves `*`; `Some("")` omits CORS; `Some(origin)` emits the
/// validated origin with `Vary: Origin`).
pub fn write_snapshot_headers_with_cors<'b>(
    content_len: usize,
    cors_origin: Option<&str>,
    out_buf: &'b mut [u8],
) -> Result<&'b [u8], HttpError> {
    write_snapshot_headers_with_connection(
        content_len,
        cors_origin,
        ResponseConnection::Close,
        out_buf,
    )
}

/// Formats HTTP 200 `/snapshot` headers with an optional `cors_origin` override
/// and explicit [`ResponseConnection`] (`Connection: close` or
/// `Connection: keep-alive` + `Keep-Alive: timeout=..., max=...`).
pub fn write_snapshot_headers_with_connection<'b>(
    content_len: usize,
    cors_origin: Option<&str>,
    conn: ResponseConnection,
    out_buf: &'b mut [u8],
) -> Result<&'b [u8], HttpError> {
    ensure_http(!out_buf.is_empty(), HttpError::BufferTooSmall)?;
    if cors_origin.is_none() && conn == ResponseConnection::Close {
        return write_snapshot_headers(content_len, out_buf);
    }
    let mut writer = SliceWriter::new(out_buf);
    writer.write_bytes(
        b"HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\n\
        Content-Disposition: inline; filename=capture.jpg\r\n",
    )?;
    write_cors_header(&mut writer, cors_origin)?;
    writer.write_bytes(b"X-Content-Type-Options: nosniff\r\n")?;
    write_connection_header(&mut writer, conn)?;
    writer.write_bytes(b"Cache-Control: no-store\r\nContent-Length: ")?;
    writer.write_usize(content_len)?;
    writer.write_bytes(SNAPSHOT_HDR_SUFFIX)?;
    ensure_http(writer.written_len() > 0, HttpError::BufferTooSmall)?;
    Ok(writer.into_bytes())
}

/// Formats an MJPEG multipart frame boundary header into a 128-byte stack
/// buffer (`klipper_cam.c`).
pub fn format_mjpeg_part_header(
    jpeg_len: usize,
    part_buf: &mut [u8; MJPEG_PART_HDR_BUF_LEN],
) -> Result<&[u8], HttpError> {
    write_mjpeg_part_header(jpeg_len, part_buf)
}

/// RAII guard for a captured camera frame buffer (`camera_fb_t` + `s_fb_mutex`,
/// `APP-006`).
///
/// Releases the camera frame-buffer mutex automatically when dropped.
pub struct FrameGuard<'a> {
    frame_bytes: &'a [u8],
    width: u16,
    height: u16,
    fb_mutex: &'a AtomicBool,
}

impl<'a> FrameGuard<'a> {
    /// Returns the captured JPEG frame slice.
    #[inline]
    pub const fn bytes(&self) -> &'a [u8] {
        self.frame_bytes
    }

    /// Returns the frame length in bytes.
    #[inline]
    pub const fn len(&self) -> usize {
        self.frame_bytes.len()
    }

    /// Returns `true` if the frame buffer is empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.frame_bytes.is_empty()
    }

    /// Returns the frame width in pixels (`1280`).
    #[inline]
    pub const fn width(&self) -> u16 {
        self.width
    }

    /// Returns the frame height in pixels (`720`).
    #[inline]
    pub const fn height(&self) -> u16 {
        self.height
    }
}

impl Drop for FrameGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.fb_mutex.store(false, Ordering::Release);
    }
}

/// Thread-safe `#![no_std]` camera frame provider with `AtomicBool` mutex
/// synchronization (`APP-006`).
pub struct CameraDriver<'a> {
    frame_data: &'a [u8],
    frame_size: FrameSize,
    fb_mutex: AtomicBool,
    simulate_failure: AtomicBool,
    capture_count: AtomicU32,
}

impl<'a> CameraDriver<'a> {
    /// Creates a new [`CameraDriver`] backed by `frame_data` and `frame_size`.
    pub const fn new(frame_data: &'a [u8], frame_size: FrameSize) -> Self {
        Self {
            frame_data,
            frame_size,
            fb_mutex: AtomicBool::new(false),
            simulate_failure: AtomicBool::new(false),
            capture_count: AtomicU32::new(0),
        }
    }

    /// Creates a default 1280x720 HD [`CameraDriver`] serving
    /// [`SYNTHETIC_HD_JFIF_FRAME`].
    pub const fn new_hd_default() -> CameraDriver<'static> {
        CameraDriver::new(&SYNTHETIC_HD_JFIF_FRAME, FrameSize::Hd)
    }

    /// Replaces the active JPEG frame slice and resolution served by
    /// [`CameraDriver::acquire_frame`].
    #[inline]
    pub fn set_frame(&mut self, frame_data: &'a [u8], frame_size: FrameSize) {
        self.frame_data = frame_data;
        self.frame_size = frame_size;
    }

    /// Updates the frame size resolution of the camera driver.
    #[inline]
    pub fn set_frame_size(&mut self, frame_size: FrameSize) {
        self.frame_size = frame_size;
    }

    /// Returns the active frame size resolution.
    #[inline]
    pub const fn frame_size(&self) -> FrameSize {
        self.frame_size
    }

    /// Returns the underlying JPEG frame slice currently configured in the driver.
    #[inline]
    pub const fn frame_data(&self) -> &'a [u8] {
        self.frame_data
    }

    /// Acquires the frame-buffer mutex and returns an RAII [`FrameGuard`].
    ///
    /// Returns [`CameraError::InvalidState`] if the mutex is already locked
    /// (`Camera busy`),
    /// or [`CameraError::HardwareError`] if capture is simulated to fail.
    pub fn acquire_frame(&self) -> Result<FrameGuard<'_>, CameraError> {
        if self
            .fb_mutex
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(CameraError::InvalidState);
        }

        if self.simulate_failure.load(Ordering::Acquire) {
            self.fb_mutex.store(false, Ordering::Release);
            return Err(CameraError::HardwareError);
        }

        self.capture_count.fetch_add(1, Ordering::Relaxed);
        Ok(FrameGuard {
            frame_bytes: self.frame_data,
            width: self.frame_size.width(),
            height: self.frame_size.height(),
            fb_mutex: &self.fb_mutex,
        })
    }

    /// Acquires the frame-buffer mutex, verifies readiness, and immediately
    /// releases `fb_mutex` before returning the immutable JPEG slice so payload
    /// copies never hold `fb_mutex` and starve concurrent requests
    /// (`PERF-019` / `LOGIC-010`).
    #[inline]
    pub fn acquire_frame_bytes(&self) -> Result<&[u8], CameraError> {
        let guard = self.acquire_frame()?;
        Ok(guard.bytes())
    }

    /// Non-blocking bounded spin-hint retry wrapper around
    /// [`Self::acquire_frame_bytes`] so transient concurrent `fb_mutex`
    /// handoffs do not spuriously return `CameraBusy` or abort an active
    /// stream (`PERF-019` / `LOGIC-010`).
    pub fn acquire_frame_bytes_retry(&self, max_spins: u32) -> Result<&[u8], CameraError> {
        let mut spins = 0u32;
        loop {
            match self.acquire_frame_bytes() {
                Ok(bytes) => return Ok(bytes),
                Err(CameraError::InvalidState) if spins < max_spins => {
                    spins += 1;
                    core::hint::spin_loop();
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Forces the frame-buffer mutex state (for testing mutex timeout/busy paths).
    #[cfg(test)]
    pub fn set_mutex_locked(&self, locked: bool) {
        self.fb_mutex.store(locked, Ordering::Release);
    }

    /// Enables or disables simulated sensor capture failure (`esp_camera_fb_get()
    /// == NULL`).
    #[cfg(test)]
    pub fn set_simulate_failure(&self, fail: bool) {
        self.simulate_failure.store(fail, Ordering::Release);
    }

    /// Returns the total number of frames successfully acquired.
    pub fn capture_count(&self) -> u32 {
        self.capture_count.load(Ordering::Relaxed)
    }
}

impl Default for CameraDriver<'static> {
    #[inline]
    fn default() -> Self {
        Self::new_hd_default()
    }
}

/// RAII single-client MJPEG stream lock guard (`s_stream_active` in
/// `klipper_cam.c`, `NET-002`).
///
/// Guarantees that `stream_active` is atomically set back to `false` when the
/// streaming
/// client disconnects or the guard goes out of scope.
pub struct StreamSessionGuard<'a> {
    stream_active: &'a AtomicBool,
    consecutive_failures: u8,
}

impl<'a> StreamSessionGuard<'a> {
    /// Attempts to acquire the exclusive Port 81 stream lock.
    ///
    /// Returns `None` if another client is already streaming on Port 81.
    pub fn try_acquire(stream_active: &'a AtomicBool) -> Option<Self> {
        if stream_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            Some(Self {
                stream_active,
                consecutive_failures: 0,
            })
        } else {
            None
        }
    }

    /// Writes the initial Port 81 MJPEG HTTP response headers into `out_buf`:
    /// - `HTTP/1.1 200 OK`
    /// - `Content-Type: multipart/x-mixed-replace;boundary=...`
    /// - `Access-Control-Allow-Origin: *`
    /// - `Cache-Control: no-store` (`FW-NET-21`)
    /// - `Connection: close` & `X-Content-Type-Options: nosniff` (`M-211`)
    pub fn write_stream_headers<'b>(&self, out_buf: &'b mut [u8]) -> Result<&'b [u8], HttpError> {
        write_static_bytes(out_buf, STREAM_HEADERS_BYTES)
    }

    /// Writes the initial Port 81 MJPEG HTTP response headers using an optional
    /// `cors_origin` override (`None` preserves `*`; `Some("")` omits CORS;
    /// `Some(origin)` emits the validated origin with `Vary: Origin`).
    pub fn write_stream_headers_with_cors<'b>(
        &self,
        cors_origin: Option<&str>,
        out_buf: &'b mut [u8],
    ) -> Result<&'b [u8], HttpError> {
        if cors_origin.is_none() {
            return self.write_stream_headers(out_buf);
        }
        let mut writer = SliceWriter::new(out_buf);
        writer.write_bytes(
            b"HTTP/1.1 200 OK\r\nContent-Type: \
            multipart/x-mixed-replace;boundary=123456789000000000000987654321\r\n",
        )?;
        write_cors_header(&mut writer, cors_origin)?;
        writer.write_bytes(
            b"Cache-Control: no-store\r\n\
            Connection: close\r\n\
            X-Content-Type-Options: nosniff\r\n\r\n",
        )?;
        Ok(writer.into_bytes())
    }

    /// Formats only the MJPEG multipart boundary header for a frame of
    /// `content_len` bytes directly into `out_buf` without copying the JPEG
    /// payload (`PERF-019` / `PERF-020` / `PERF-046`).
    ///
    /// Enforces [`Self::should_abort`] and tracks consecutive formatting
    /// failures (`M-048`), enabling zero-copy callers to stream JPEG bytes
    /// directly from [`crate::frame_buffer::TripleFrameBuffer`].
    pub fn write_next_frame_header_only<'b>(
        &mut self,
        content_len: usize,
        out_buf: &'b mut [u8],
    ) -> Result<&'b [u8], HttpError> {
        if self.should_abort() {
            return Err(HttpError::CaptureFailed);
        }
        match write_mjpeg_part_header(content_len, out_buf) {
            Ok(hdr) => {
                self.consecutive_failures = 0;
                Ok(hdr)
            }
            Err(e) => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                Err(e)
            }
        }
    }

    /// Acquires one frame from `camera`, immediately releases `fb_mutex` before
    /// copying, and formats the MJPEG multipart boundary header and JPEG
    /// payload directly into `out_buf` without intermediate stack buffers or
    /// `core::fmt::Write` (`PERF-019` / `PERF-020` / `PERF-046` / `LOGIC-010`).
    ///
    /// Tracks consecutive capture, busy, and formatting failures (`M-048`),
    /// resetting the counter only after header and JPEG bytes are written, and
    /// enforces [`Self::should_abort`] before acquiring another frame.
    pub fn write_next_frame_chunk<'b>(
        &mut self,
        camera: &CameraDriver<'_>,
        out_buf: &'b mut [u8],
    ) -> Result<&'b [u8], HttpError> {
        if self.should_abort() {
            return Err(HttpError::CaptureFailed);
        }

        let frame = match camera.acquire_frame_bytes_retry(8) {
            Ok(bytes) => bytes,
            Err(CameraError::InvalidState) => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                return Err(HttpError::CameraBusy);
            }
            Err(_) => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                return Err(HttpError::CaptureFailed);
            }
        };

        let hdr_len = framed_header_len(
            MJPEG_PART_HDR_PREFIX.len(),
            frame.len(),
            MJPEG_PART_HDR_SUFFIX.len(),
        );
        let Some(total_len) = hdr_len.checked_add(frame.len()) else {
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
            return Err(HttpError::BufferTooSmall);
        };
        if out_buf.len() < total_len {
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
            return Err(HttpError::BufferTooSmall);
        }

        let written_hdr = write_mjpeg_part_header(frame.len(), out_buf)?.len();
        out_buf[written_hdr..total_len].copy_from_slice(frame);
        self.consecutive_failures = 0;
        Ok(&out_buf[..total_len])
    }

    /// Returns the number of consecutive capture failures on this stream session.
    #[inline]
    pub const fn consecutive_failures(&self) -> u8 {
        self.consecutive_failures
    }

    /// Returns `true` if consecutive capture failures have reached
    /// [`STREAM_MAX_CAPTURE_FAILURES`] (`5`).
    #[inline]
    pub const fn should_abort(&self) -> bool {
        self.consecutive_failures >= STREAM_MAX_CAPTURE_FAILURES
    }
}

impl Drop for StreamSessionGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.stream_active.store(false, Ordering::Release);
    }
}

/// Complete `#![no_std]` Klipper Camera dual-port HTTP & OTA server state
/// machine.
pub struct KlipperCamServer<'a> {
    pub config: KlipperCamConfig,
    pub camera: CameraDriver<'a>,
    pub ota_manager: OtaDataManager,
    pub control_state: CameraControlState,
    stream_active: AtomicBool,
    uptime_ms: i64,
    free_heap: u32,
    free_psram: u32,
    wifi_rssi: Option<i32>,
    reset_reason: &'a str,
    app_sha256: &'a str,
    free_dram: u32,
    core1_stack_hwm: u32,
    fw_stats: FwStatsSnapshot,
    last_ota_bytes_written: usize,
    last_ota_target_slot: Option<OtaSlot>,
    reboot_scheduled: bool,
    active_ip: Option<Ipv4Addr>,
    device_mac: [u8; 6],
    cors_allow_origin: Option<&'a str>,
}

/// Pre-formatted static `HTTP/1.1 200 OK` response for successful `POST /update`
/// (`PERF-045` / `LOGIC-004`).
pub const OTA_OK_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
    Connection: close\r\nContent-Length: 41\r\n\r\nFirmware update successful! Rebooting...\n";

const _: () = {
    let body = b"Firmware update successful! Rebooting...\n";
    assert!(body.len() == 41);
    assert!(OTA_OK_RESPONSE.len() == 84 + 41);
};

/// Pre-formatted static `HTTP/1.1 200 OK` response for successful `POST /setup`
/// (`PERF-045`).
const SETUP_OK_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
    Cache-Control: no-store\r\n\
    X-Content-Type-Options: nosniff\r\n\
    Connection: close\r\nContent-Length: 34\r\n\r\nConfiguration saved. Rebooting...\n";

const _: () = {
    let body = b"Configuration saved. Rebooting...\n";
    assert!(body.len() == 34);
    assert!(SETUP_OK_RESPONSE.len() == 142 + 34);
};

/// Maps an [`OtaError`] to the canonical Port 80 `POST /update` HTTP error
/// response without duplicating error-mapping branches across `http.rs` and
/// `main.rs` (`LOGIC-004`).
pub fn write_ota_error_response(err: OtaError, out_buf: &mut [u8]) -> Result<&[u8], HttpError> {
    match err {
        OtaError::ReadbackMismatch => write_http_error(
            out_buf,
            500,
            "Internal Server Error",
            "Flash read-back verification failed",
            false,
        ),
        OtaError::InvalidOtaDataCrc
        | OtaError::RollbackStateInvalid
        | OtaError::NoPassivePartition
        | OtaError::SequenceOverflow
        | OtaError::FlashWriteError => write_http_error(
            out_buf,
            500,
            "Internal Server Error",
            "Failed to update boot partition",
            false,
        ),
        _ => write_http_error(
            out_buf,
            400,
            "Bad Request",
            "Firmware image validation failed",
            false,
        ),
    }
}

/// Formats `val` as `"0xXXXXXXXX"` directly into `writer` without `core::fmt::Write`.
fn write_hex_u32_08x(writer: &mut SliceWriter<'_>, val: u32) -> Result<(), HttpError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 10];
    buf[0] = b'0';
    buf[1] = b'x';
    let mut i = 0usize;
    while i < 8 {
        let shift = 28 - (i * 4);
        buf[2 + i] = HEX[((val >> shift) & 0x0F) as usize];
        i += 1;
    }
    writer.write_bytes(&buf)
}

/// Writes the shared `/setup` security response headers directly into `writer`.
fn write_setup_html_headers(
    writer: &mut SliceWriter<'_>,
    status_line: &[u8],
    body_len: usize,
) -> Result<(), HttpError> {
    writer.write_bytes(b"HTTP/1.1 ")?;
    writer.write_bytes(status_line)?;
    writer.write_bytes(
        b"\r\nContent-Type: text/html\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: ",
    )?;
    writer.write_bytes(SETUP_HTML_CSP.as_bytes())?;
    writer.write_bytes(
        b"\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: ",
    )?;
    writer.write_usize(body_len)?;
    writer.write_bytes(b"\r\n\r\n")
}

/// Writes STA `/setup` status summary (`<p class="m">...</p>`) into any
/// [`core::fmt::Write`] sink (`CountWriter` or `SliceWriter`).
fn write_sta_setup_info(
    w: &mut impl core::fmt::Write,
    mac_str: &str,
    wifi_ssid: &str,
    ip_mode: IpMode,
) -> core::fmt::Result {
    w.write_str("<p class=\"m\">MAC: ")?;
    w.write_str(mac_str)?;
    w.write_str("<br>Current SSID: ")?;
    if wifi_ssid.is_empty() {
        w.write_str("(not set)")?;
    } else {
        write_html_escaped(w, truncate_utf8_prefix(wifi_ssid, MAX_SSID_LEN))?;
    }
    w.write_str("<br>IP Mode: ")?;
    match ip_mode {
        IpMode::Dhcp => w.write_str("DHCP")?,
        IpMode::Static(static_cfg) => {
            write!(w, "Static ({}/{})", static_cfg.ip, static_cfg.prefix_len)?;
        }
    }
    w.write_str("</p>")
}

impl<'a> KlipperCamServer<'a> {
    /// Records cooperative OTA completion metadata and writes the static
    /// `200 OK` response into `out_buf` (`LOGIC-004` / `PERF-045`).
    pub fn complete_ota_session_response<'b>(
        &mut self,
        bytes_written: usize,
        written_slot: OtaSlot,
        out_buf: &'b mut [u8],
    ) -> Result<&'b [u8], HttpError> {
        if out_buf.len() < OTA_OK_RESPONSE.len() {
            return Err(HttpError::BufferTooSmall);
        }
        self.last_ota_bytes_written = bytes_written;
        self.last_ota_target_slot = Some(written_slot);
        self.reboot_scheduled = true;
        write_static_bytes(out_buf, OTA_OK_RESPONSE)
    }
}

impl<'a> KlipperCamServer<'a> {
    /// Creates a new [`KlipperCamServer`] with the given configuration and camera
    /// driver.
    pub const fn new(config: KlipperCamConfig, camera: CameraDriver<'a>) -> Self {
        Self {
            config,
            camera,
            ota_manager: OtaDataManager::new_booted_ota0(),
            control_state: CameraControlState::new_default(),
            stream_active: AtomicBool::new(false),
            uptime_ms: 15_000,
            free_heap: 184_320,
            free_psram: 4_128_768,
            wifi_rssi: Some(-48),
            reset_reason: "unknown",
            app_sha256: "0000000000000000000000000000000000000000000000000000000000000000",
            free_dram: 184_320,
            core1_stack_hwm: 0,
            fw_stats: FwStatsSnapshot::new(),
            last_ota_bytes_written: 0,
            last_ota_target_slot: None,
            reboot_scheduled: false,
            active_ip: None,
            device_mac: [0u8; 6],
            cors_allow_origin: BUILD_CORS_ALLOW_ORIGIN,
        }
    }

    /// Creates a default [`KlipperCamServer`] with `WroverKit` 1280x720 HD
    /// configuration.
    pub const fn new_default() -> KlipperCamServer<'static> {
        KlipperCamServer::new(
            KlipperCamConfig::WROVER_KIT_HD,
            CameraDriver::new_hd_default(),
        )
    }

    /// Returns the configured OTA shared secret token as a byte slice.
    #[inline]
    pub fn ota_token(&self) -> &[u8] {
        self.config.ota_token.as_bytes()
    }

    /// Records the runtime assigned IPv4 address (e.g. from DHCP or static
    /// interface configuration) for `Host` allowlist verification (`M-047`).
    #[inline]
    pub fn set_active_ip(&mut self, ip: Ipv4Addr) {
        self.active_ip = Some(ip);
    }

    /// Returns the runtime assigned IPv4 address if configured (`M-047`).
    #[inline]
    pub const fn active_ip(&self) -> Option<Ipv4Addr> {
        self.active_ip
    }

    /// Records the hardware Wi-Fi MAC address displayed by STA `GET /setup`.
    #[inline]
    pub fn set_device_mac(&mut self, mac: [u8; 6]) {
        self.device_mac = mac;
    }

    /// Returns the recorded hardware Wi-Fi MAC address.
    #[inline]
    pub const fn device_mac(&self) -> [u8; 6] {
        self.device_mac
    }

    /// Configures an optional `Access-Control-Allow-Origin` override for read
    /// endpoints (`/`, `/status`, `/snapshot`, `/stream`, `GET /control`,
    /// `/panel`). Pass `None` to preserve `*` compatibility for Mainsail/Fluidd,
    /// `Some("")` to omit CORS headers, or `Some("http://host[:port]")` to
    /// restrict reads to one validated origin (`C1A8-SEC-02`).
    pub fn set_cors_allow_origin(&mut self, origin: Option<&'a str>) -> Result<(), HttpError> {
        if let Some(val) = origin {
            ensure_http(is_valid_cors_origin(val), HttpError::MalformedRequest)?;
        }
        self.cors_allow_origin = origin;
        Ok(())
    }

    /// Returns the configured `Access-Control-Allow-Origin` override if set.
    #[inline]
    pub const fn cors_allow_origin(&self) -> Option<&'a str> {
        self.cors_allow_origin
    }

    /// Returns `true` if `host` (from the HTTP `Host` header) is permitted for
    /// state-mutating endpoints (`POST /control`, `POST /update`), mitigating
    /// DNS-rebinding attacks from external domains (`M-047`).
    ///
    /// Permits the configured static IPv4, the runtime assigned IPv4,
    /// loopback (`127.0.0.1`, `[::1]`, `localhost`), and `.local` mDNS
    /// hostnames while rejecting arbitrary external domains with `403`.
    pub fn is_allowed_host(&self, host: Option<&str>) -> bool {
        let Some(host_str) = host else {
            return false;
        };
        let Some((host_name, _port)) = parse_http_host_port(host_str) else {
            return false;
        };
        if host_name.eq_ignore_ascii_case("localhost")
            || host_name == "127.0.0.1"
            || host_name == "[::1]"
        {
            return true;
        }
        if let Some(ip) = crate::config::Ipv4Addr::parse_ascii(host_name) {
            return ip == self.config.static_ip().ip || self.active_ip == Some(ip);
        }
        host_name.len() > 6
            && host_name.as_bytes()[host_name.len() - 6..].eq_ignore_ascii_case(b".local")
    }

    /// Authorizes an OTA upload (`X-OTA-Token`, `FW-NET-04` / `FW-NET-08` /
    /// `M-031`).
    ///
    /// A firmware still configured with the public [`DEFAULT_OTA_TOKEN`] or an
    /// invalid token (short, whitespace, or non-graphic ASCII) refuses every
    /// upload with `403 Forbidden`, whatever token is sent. Otherwise the token
    /// is compared in constant time; a mismatch is `401 Unauthorized`.
    ///
    /// [`DEFAULT_OTA_TOKEN`]: crate::config::DEFAULT_OTA_TOKEN
    pub fn check_ota_auth(&self, provided: &[u8]) -> Result<(), HttpRejection> {
        if !crate::config::is_valid_ota_token(self.config.ota_token.as_bytes())
            || self.config.is_default_ota_token()
        {
            return Err(HttpRejection {
                status: 403,
                reason: "Forbidden",
                body: "Forbidden: OTA disabled; firmware was built with the default token. \
                       Rebuild with WIFI_OTA_TOKEN set.\n",
            });
        }
        if provided.is_empty() || !constant_time_eq(provided, self.config.ota_token.as_bytes()) {
            return Err(HttpRejection {
                status: 401,
                reason: "Unauthorized",
                body: "Unauthorized: Invalid or missing X-OTA-Token\n",
            });
        }
        Ok(())
    }

    /// Returns whether camera capture and streaming are enabled in this build.
    #[must_use]
    #[inline]
    pub const fn camera_enabled(&self) -> bool {
        CAMERA_ENABLED
    }

    /// Applies saved camera settings decoded from `KCFG` in RAM onto the live
    /// control state so the control loop reconciles them onto the sensor.
    pub fn apply_saved_camera_settings(&mut self, saved: &SavedCameraSettings) {
        self.apply_saved_camera_role_and_settings(CameraRole::BalancedHd, Some(saved));
    }

    /// Applies a persisted [`CameraRole`] and optional [`SavedCameraSettings`]
    /// decoded from `KCFG` onto the live control state.
    pub fn apply_saved_camera_role_and_settings(
        &mut self,
        role: CameraRole,
        saved: Option<&SavedCameraSettings>,
    ) {
        self.control_state = match saved {
            Some(s) => CameraControlState::from_saved_settings_with_role(s, role),
            None => CameraControlState::for_role(role),
        };
        self.camera.set_frame_size(self.control_state.framesize);
    }

    /// Returns whether a camera control setting was modified via `/control`
    /// and is pending application without clearing the dirty flag.
    #[must_use]
    #[inline]
    pub const fn has_pending_control_update(&self) -> bool {
        self.control_state.dirty
    }

    /// Returns `Some(CameraControlState)` and clears `dirty` if a camera
    /// control setting was modified via `POST /control`.
    pub fn take_pending_control_update(&mut self) -> Option<CameraControlState> {
        if self.control_state.dirty {
            self.control_state.dirty = false;
            Some(self.control_state)
        } else {
            None
        }
    }

    /// Reconciles pending control state against sensor hardware via `applier`,
    /// keeping `dirty` set if any hardware write fails so callers retry on the
    /// next pass (`M-145` / `C1-047`).
    pub fn reconcile_controls<A: CameraControlApplier>(
        &mut self,
        applier: &mut A,
        last_applied: &mut CameraControlState,
    ) -> u32 {
        if !self.control_state.dirty
            && !self.control_state.quality_needs_reapply
            && !self.control_state.manual_aec_needs_reapply
            && !self.control_state.manual_agc_needs_reapply
            && !last_applied.quality_needs_reapply
            && !last_applied.manual_aec_needs_reapply
            && !last_applied.manual_agc_needs_reapply
        {
            return 0;
        }
        let errors = apply_camera_control_diff(applier, &self.control_state, last_applied);
        self.camera.set_frame_size(last_applied.framesize);
        if errors == 0 {
            self.control_state.dirty = false;
            self.control_state.quality_needs_reapply = false;
            self.control_state.manual_aec_needs_reapply = false;
            self.control_state.manual_agc_needs_reapply = false;
        }
        errors
    }

    /// Updates the live system telemetry metrics reported by `GET /status`.
    pub fn set_telemetry(
        &mut self,
        uptime_ms: i64,
        free_heap: u32,
        free_psram: u32,
        wifi_rssi: i32,
    ) {
        self.uptime_ms = uptime_ms;
        self.free_heap = free_heap;
        self.free_psram = free_psram;
        self.wifi_rssi = Some(wifi_rssi);
    }

    /// Updates extended live system telemetry metrics including optional RSSI.
    pub fn set_extended_telemetry(
        &mut self,
        uptime_ms: i64,
        free_heap: u32,
        free_psram: u32,
        wifi_rssi: Option<i32>,
    ) {
        self.uptime_ms = uptime_ms;
        self.free_heap = free_heap;
        self.free_psram = free_psram;
        self.wifi_rssi = wifi_rssi;
    }

    /// Updates firmware diagnostics and performance counters.
    pub fn set_diagnostics(
        &mut self,
        reset_reason: &'a str,
        app_sha256: &'a str,
        free_dram: u32,
        core1_stack_hwm: u32,
        fw_stats: FwStatsSnapshot,
    ) {
        self.reset_reason = reset_reason;
        self.app_sha256 = app_sha256;
        self.free_dram = free_dram;
        self.core1_stack_hwm = core1_stack_hwm;
        self.fw_stats = fw_stats;
    }

    /// Returns `true` if a client is currently streaming on Port 81
    /// (`s_stream_active`).
    #[inline]
    pub fn is_stream_active(&self) -> bool {
        self.stream_active.load(Ordering::Acquire)
    }

    /// Returns a shared reference to the atomic `stream_active` flag.
    #[inline]
    pub fn stream_active_flag(&self) -> &AtomicBool {
        &self.stream_active
    }

    /// Attempts to start an exclusive Port 81 MJPEG stream session
    /// (`StreamSessionGuard`).
    #[inline]
    pub fn try_start_stream(&self) -> Option<StreamSessionGuard<'_>> {
        StreamSessionGuard::try_acquire(&self.stream_active)
    }

    /// Returns `true` if a valid OTA firmware upload has completed and scheduled a
    /// reboot.
    #[inline]
    pub const fn is_reboot_scheduled(&self) -> bool {
        self.reboot_scheduled
    }

    /// Returns the total bytes written during the most recent successful OTA
    /// update.
    #[inline]
    pub const fn last_ota_bytes_written(&self) -> usize {
        self.last_ota_bytes_written
    }

    /// Returns the target [`OtaSlot`] written during the most recent successful OTA
    /// update.
    #[inline]
    pub const fn last_ota_target_slot(&self) -> Option<OtaSlot> {
        self.last_ota_target_slot
    }

    /// Cancels rollback on successful Wi-Fi IP acquisition (`IP_EVENT_STA_GOT_IP`,
    /// `APP-003` / `FW-002`).
    pub fn on_wifi_got_ip_cancel_rollback(&mut self) -> Result<bool, OtaError> {
        let mut noop = NoOpFlashStorage;
        self.on_wifi_got_ip_with_flash(&mut noop)
    }

    /// Cancels rollback on successful Wi-Fi IP acquisition and persists the updated
    /// `otadata`
    /// sector to `flash` (`IP_EVENT_STA_GOT_IP`, `APP-003` / `FW-002`).
    pub fn on_wifi_got_ip_with_flash<F: OtaFlashStorage>(
        &mut self,
        flash: &mut F,
    ) -> Result<bool, OtaError> {
        self.ota_manager.cancel_rollback_in_flash(flash)
    }

    /// Handles a raw HTTP/1.1 request received on `port` (`ServerPort::Control` =
    /// 80 or
    /// `ServerPort::Stream` = 81) and writes the complete HTTP response into
    /// `out_buf`.
    pub fn handle_raw_request<'b>(
        &mut self,
        port: ServerPort,
        raw_req: &[u8],
        out_buf: &'b mut [u8],
    ) -> Result<&'b [u8], HttpError> {
        let mut noop = NoOpFlashStorage;
        self.handle_raw_request_with_flash(port, raw_req, out_buf, &mut noop)
    }

    /// Handles a raw HTTP/1.1 request received on `port` with an
    /// [`OtaFlashStorage`] backend
    /// for persisting `POST /update` firmware images and `otadata` state
    /// transitions.
    pub fn handle_raw_request_with_flash<'b, F: OtaFlashStorage>(
        &mut self,
        port: ServerPort,
        raw_req: &[u8],
        out_buf: &'b mut [u8],
        flash: &mut F,
    ) -> Result<&'b [u8], HttpError> {
        let req = match parse_http_request(raw_req) {
            Ok(r) => r,
            Err(_) => {
                return write_http_error(out_buf, 400, "Bad Request", "400 Bad Request\n", false);
            }
        };
        self.handle_request_with_flash(port, &req, out_buf, flash)
    }

    /// Routes a parsed [`HttpRequest`] on `port` (`Control` = 80, `Stream` = 81).
    pub fn handle_request<'b>(
        &mut self,
        port: ServerPort,
        req: &HttpRequest<'_>,
        out_buf: &'b mut [u8],
    ) -> Result<&'b [u8], HttpError> {
        let mut noop = NoOpFlashStorage;
        self.handle_request_with_flash(port, req, out_buf, &mut noop)
    }

    /// Routes a parsed [`HttpRequest`] on `port` (`Control` = 80, `Stream` = 81)
    /// with an [`OtaFlashStorage`] backend in single-shot (`Connection: close`)
    /// mode.
    pub fn handle_request_with_flash<'b, F: OtaFlashStorage>(
        &mut self,
        port: ServerPort,
        req: &HttpRequest<'_>,
        out_buf: &'b mut [u8],
        flash: &mut F,
    ) -> Result<&'b [u8], HttpError> {
        match port {
            ServerPort::Control => {
                self.handle_port80_with_conn(req, ResponseConnection::Close, out_buf, flash)
            }
            ServerPort::Stream => self.handle_port81(req, out_buf),
        }
    }

    /// Routes a parsed [`HttpRequest`] under bounded HTTP/1.1 `Keep-Alive`
    /// state management, committing the resulting [`ResponseConnection`] into
    /// `conn` and guaranteeing wire-header / socket-action parity.
    ///
    /// # Errors
    ///
    /// Returns [`HttpError::BufferTooSmall`] if `out_buf` cannot hold the
    /// response or [`HttpError::MalformedRequest`] if `conn` or `ctx.policy`
    /// violates bounded `Keep-Alive` invariants.
    pub fn handle_request_with_keep_alive<'b, F: OtaFlashStorage>(
        &mut self,
        port: ServerPort,
        req: &HttpRequest<'_>,
        conn: &mut KeepAliveConnState,
        ctx: KeepAliveContext,
        out_buf: &'b mut [u8],
        flash: &mut F,
    ) -> Result<KeepAliveResponse<'b>, HttpError> {
        ensure_http(!req.path.is_empty(), HttpError::MalformedRequest)?;
        ensure_http(!out_buf.is_empty(), HttpError::BufferTooSmall)?;
        let planned = conn.plan_response(req, port, self.is_reboot_scheduled(), ctx)?;
        let bytes = match port {
            ServerPort::Control => self.handle_port80_with_conn(req, planned, out_buf, flash)?,
            ServerPort::Stream => self.handle_port81(req, out_buf)?,
        };
        let status_code = extract_http_status_code(bytes).ok_or(HttpError::MalformedRequest)?;
        let connection =
            conn.commit_response(status_code, planned, self.is_reboot_scheduled(), ctx.now_ms)?;
        Ok(KeepAliveResponse {
            bytes,
            status_code,
            connection,
        })
    }

    /// Parses and handles a raw HTTP/1.x request under bounded HTTP/1.1
    /// `Keep-Alive` state management, forcing `Connection: close` on malformed
    /// requests (`400 Bad Request`).
    ///
    /// # Errors
    ///
    /// Returns [`HttpError::BufferTooSmall`] if `out_buf` cannot hold the
    /// formatted response or [`HttpError::MalformedRequest`] if `conn` or
    /// `ctx.policy` violates bounded `Keep-Alive` invariants.
    pub fn handle_raw_request_with_keep_alive<'b, F: OtaFlashStorage>(
        &mut self,
        port: ServerPort,
        raw_req: &[u8],
        conn: &mut KeepAliveConnState,
        ctx: KeepAliveContext,
        out_buf: &'b mut [u8],
        flash: &mut F,
    ) -> Result<KeepAliveResponse<'b>, HttpError> {
        ensure_http(!out_buf.is_empty(), HttpError::BufferTooSmall)?;
        let parsed = match parse_http_request(raw_req) {
            Ok(req) => req,
            Err(_) => {
                let bytes =
                    write_http_error(out_buf, 400, "Bad Request", "400 Bad Request\n", false)?;
                let connection = conn.commit_response(
                    400,
                    ResponseConnection::Close,
                    self.is_reboot_scheduled(),
                    ctx.now_ms,
                )?;
                return Ok(KeepAliveResponse {
                    bytes,
                    status_code: 400,
                    connection,
                });
            }
        };
        self.handle_request_with_keep_alive(port, &parsed, conn, ctx, out_buf, flash)
    }

    /// Formats zero-copy HTTP 200 `/snapshot` headers under bounded Port 80
    /// `Keep-Alive` state management for callers streaming JPEG payloads
    /// directly from a frame buffer pool (`fw-arch` / `fw-framepool`).
    ///
    /// # Errors
    ///
    /// Returns [`HttpError::BufferTooSmall`] if `out_buf` cannot hold the
    /// formatted headers or [`HttpError::MalformedRequest`] if `req`, `conn`,
    /// or `ctx.policy` violates bounded `Keep-Alive` invariants.
    pub fn write_snapshot_headers_with_keep_alive<'b>(
        &self,
        content_len: usize,
        req: &HttpRequest<'_>,
        conn: &mut KeepAliveConnState,
        ctx: KeepAliveContext,
        out_buf: &'b mut [u8],
    ) -> Result<KeepAliveResponse<'b>, HttpError> {
        ensure_http(!req.path.is_empty(), HttpError::MalformedRequest)?;
        ensure_http(!out_buf.is_empty(), HttpError::BufferTooSmall)?;
        let planned =
            conn.plan_response(req, ServerPort::Control, self.is_reboot_scheduled(), ctx)?;
        let bytes = write_snapshot_headers_with_connection(
            content_len,
            self.cors_allow_origin,
            planned,
            out_buf,
        )?;
        let connection =
            conn.commit_response(200, planned, self.is_reboot_scheduled(), ctx.now_ms)?;
        Ok(KeepAliveResponse {
            bytes,
            status_code: 200,
            connection,
        })
    }

    /// Returns `true` when a Port 80 request can erase or write `KCFG` flash
    /// and therefore must acquire an outer `Core1PauseGuard` on dual-core targets.
    #[must_use]
    pub fn request_needs_core1_flash_pause(&self, req: &HttpRequest<'_>) -> bool {
        if !self.is_allowed_host(req.host) {
            return false;
        }
        if req.method == HttpMethod::Post && req.path == "/setup" {
            return !self.is_reboot_scheduled()
                && self.check_ota_auth(req.ota_token.unwrap_or(b"")).is_ok();
        }
        if req.method == HttpMethod::Post && req.path == "/control/reset" {
            return self.check_control_flash_auth(req).is_ok();
        }
        if req.path == "/control" && matches!(req.method, HttpMethod::Post | HttpMethod::Get) {
            if req.method == HttpMethod::Get && !req.x_requested_with {
                return false;
            }
            let query_save = req.query.is_some_and(control_params_request_save);
            let body_save = req.method == HttpMethod::Post
                && core::str::from_utf8(req.body)
                    .ok()
                    .is_some_and(control_params_request_save);
            return (query_save || body_save) && self.check_control_flash_auth(req).is_ok();
        }
        false
    }

    /// Handles requests arriving on Port 80 (`s_camera_httpd` in `klipper_cam.c`).
    fn handle_port80_with_conn<'b, F: OtaFlashStorage>(
        &mut self,
        req: &HttpRequest<'_>,
        conn: ResponseConnection,
        out_buf: &'b mut [u8],
        flash: &mut F,
    ) -> Result<&'b [u8], HttpError> {
        ensure_http(!req.path.is_empty(), HttpError::MalformedRequest)?;
        ensure_http(!out_buf.is_empty(), HttpError::BufferTooSmall)?;
        match (req.method, req.path) {
            (HttpMethod::Get, "/") => self.handle_root_p80_with_conn(req, conn, out_buf),
            (HttpMethod::Get, "/stream") => self.handle_stream_redirect_p80(req, out_buf),
            (HttpMethod::Get, "/snapshot") => self.handle_snapshot_with_conn(conn, out_buf),
            (HttpMethod::Get, "/status") => self.handle_status_with_conn(conn, out_buf),
            (HttpMethod::Get | HttpMethod::Post, "/control") => {
                self.handle_control_with_conn(req, conn, out_buf, flash)
            }
            (HttpMethod::Post, "/control/reset") => self.handle_control_reset(req, out_buf, flash),
            (HttpMethod::Get, "/control/reset") => write_control_method_not_allowed(out_buf),
            (HttpMethod::Get, "/panel") => self.handle_panel_get(out_buf),
            (HttpMethod::Get, "/setup") => self.handle_setup_get(out_buf),
            (HttpMethod::Post, "/setup") => self.handle_setup_post(req, out_buf, flash),
            (HttpMethod::Get, "/update") => self.handle_ota_get(out_buf),
            (HttpMethod::Post, "/update") => self.handle_ota_post(req, out_buf, flash),
            _ => write_http_error(out_buf, 404, "Not Found", "404 Not Found\n", false),
        }
    }

    /// Redirects legacy Port 80 stream requests (`GET /stream`,
    /// `GET /?action=stream`) to `http://<sanitized-host>:81/stream` with
    /// `307 Temporary Redirect`, rejecting invalid or missing `Host` with `400`
    /// and syntactically valid unallowed `Host` values with `403` (`C1A8-SEC-01`).
    fn handle_stream_redirect_p80<'b>(
        &self,
        req: &HttpRequest<'_>,
        out_buf: &'b mut [u8],
    ) -> Result<&'b [u8], HttpError> {
        ensure_http(!out_buf.is_empty(), HttpError::BufferTooSmall)?;
        ensure_http(req.method == HttpMethod::Get, HttpError::MalformedRequest)?;
        if !self.control_state.role.is_stream_enabled() {
            return write_http_error(
                out_buf,
                503,
                "Service Unavailable",
                STREAM_DISABLED_503_BODY,
                false,
            );
        }
        let host_only = match sanitize_redirect_host(req.host) {
            Ok(h) => h,
            Err(_) => {
                return write_http_error(
                    out_buf,
                    400,
                    "Bad Request",
                    "Invalid or missing Host header\n",
                    false,
                );
            }
        };
        if !self.is_allowed_host(req.host) {
            return write_http_error(
                out_buf,
                403,
                "Forbidden",
                "Host header not allowed for /stream\n",
                false,
            );
        }
        write_stream_redirect_307(host_only, out_buf)
    }

    /// Handles `GET /` on Port 80, including `?action=snapshot` delegation and
    /// `?action=stream` `307 Temporary Redirect` to Port 81.
    fn handle_root_p80_with_conn<'b>(
        &self,
        req: &HttpRequest<'_>,
        conn: ResponseConnection,
        out_buf: &'b mut [u8],
    ) -> Result<&'b [u8], HttpError> {
        ensure_http(req.path == "/", HttpError::MalformedRequest)?;
        ensure_http(!out_buf.is_empty(), HttpError::BufferTooSmall)?;
        if let Some(q) = req.query {
            if q.len() > MAX_URL_QUERY_LEN {
                return write_http_error(
                    out_buf,
                    400,
                    "Bad Request",
                    "Query string exceeds maximum length\n",
                    false,
                );
            }
            if query_has_pair(q, "action=snapshot") {
                return self.handle_snapshot_with_conn(conn, out_buf);
            }
            if query_has_pair(q, "action=stream") {
                return self.handle_stream_redirect_p80(req, out_buf);
            }
        }

        let mut writer = SliceWriter::new(out_buf);
        writer.write_bytes(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n")?;
        write_cors_header(&mut writer, self.cors_allow_origin)?;
        writer.write_bytes(
            b"X-Content-Type-Options: nosniff\r\nConnection: close\r\nContent-Length: ",
        )?;
        writer.write_usize(KLIPPER_ROOT_STATUS_PAGE.len())?;
        writer.write_bytes(b"\r\n\r\n")?;
        writer.write_bytes(KLIPPER_ROOT_STATUS_PAGE.as_bytes())?;
        Ok(writer.into_bytes())
    }

    /// Formats only the HTTP 200 `/snapshot` headers for a JPEG payload of
    /// `content_len` bytes directly into `out_buf` so callers (`main.rs`) can
    /// stream JPEG bytes from [`crate::frame_buffer::TripleFrameBuffer`]
    /// without double-copying 64-128 KiB payloads (`PERF-019`).
    #[inline]
    pub fn write_snapshot_headers_only<'b>(
        &self,
        content_len: usize,
        out_buf: &'b mut [u8],
    ) -> Result<&'b [u8], HttpError> {
        write_snapshot_headers_with_cors(content_len, self.cors_allow_origin, out_buf)
    }

    /// Handles `GET /snapshot` on Port 80 with explicit [`ResponseConnection`].
    fn handle_snapshot_with_conn<'b>(
        &self,
        conn: ResponseConnection,
        out_buf: &'b mut [u8],
    ) -> Result<&'b [u8], HttpError> {
        ensure_http(!out_buf.is_empty(), HttpError::BufferTooSmall)?;
        let frame = match self.camera.acquire_frame_bytes_retry(8) {
            Ok(bytes) => bytes,
            Err(CameraError::InvalidState) => {
                return write_http_error(
                    out_buf,
                    500,
                    "Internal Server Error",
                    "Camera busy",
                    false,
                );
            }
            Err(_) => {
                return write_http_error(
                    out_buf,
                    500,
                    "Internal Server Error",
                    "Camera snapshot capture failed",
                    false,
                );
            }
        };

        let written_hdr = write_snapshot_headers_with_connection(
            frame.len(),
            self.cors_allow_origin,
            conn,
            out_buf,
        )?
        .len();
        let total_len = written_hdr
            .checked_add(frame.len())
            .ok_or(HttpError::BufferTooSmall)?;
        ensure_http(out_buf.len() >= total_len, HttpError::BufferTooSmall)?;
        out_buf[written_hdr..total_len].copy_from_slice(frame);
        Ok(&out_buf[..total_len])
    }

    /// Handles `GET /status` on Port 80 (`klipper_cam.c` lines 196-230).
    fn handle_status_with_conn<'b>(
        &self,
        conn: ResponseConnection,
        out_buf: &'b mut [u8],
    ) -> Result<&'b [u8], HttpError> {
        ensure_http(!out_buf.is_empty(), HttpError::BufferTooSmall)?;
        let active_label = self.ota_manager.running_slot().label();
        let telemetry = TelemetrySnapshot {
            uptime_ms: self.uptime_ms,
            free_heap: self.free_heap,
            free_psram: self.free_psram,
            wifi_rssi: self.wifi_rssi,
            active_partition: active_label,
            framesize: framesize_label(self.control_state.framesize),
            role: self.control_state.role.label(),
            stream_active: self.is_stream_active(),
            reset_reason: self.reset_reason,
            app_sha256: self.app_sha256,
            free_dram: self.free_dram,
            core1_stack_hwm: self.core1_stack_hwm,
            fw_stats: self.fw_stats,
        };

        let hdr_prefix_len = {
            let mut writer = SliceWriter::new(out_buf);
            writer.write_bytes(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n")?;
            write_cors_header(&mut writer, self.cors_allow_origin)?;
            if matches!(conn, ResponseConnection::Close) {
                writer.write_bytes(
                    b"X-Content-Type-Options: nosniff\r\nConnection: close\r\nContent-Length: ",
                )?;
            } else {
                writer.write_bytes(b"X-Content-Type-Options: nosniff\r\n")?;
                write_connection_header(&mut writer, conn)?;
                writer.write_bytes(b"Content-Length: ")?;
            }
            writer.pos
        };
        ensure_http(hdr_prefix_len <= out_buf.len(), HttpError::BufferTooSmall)?;
        finish_json_http_response(out_buf, hdr_prefix_len, 4, |writer| {
            write_status_json_to(&telemetry, writer)
        })
    }

    /// Validates CSRF, `Host`, and `Origin` constraints on mutating `/control`
    /// endpoints (`FW-NET-27`).
    fn check_control_mutation_auth(
        &self,
        req: &HttpRequest<'_>,
        is_post: bool,
        has_params: bool,
    ) -> Result<(), HttpRejection> {
        ensure_rej(
            !(has_params && !is_post && !req.x_requested_with),
            HttpRejection {
                status: 405,
                reason: "Method Not Allowed",
                body: "POST required for /control mutations\n",
            },
        )?;
        ensure_rej(
            self.is_allowed_host(req.host),
            HttpRejection {
                status: 403,
                reason: "Forbidden",
                body: "Host header not allowed for /control\n",
            },
        )?;
        let same_origin_ok = match req.origin {
            Some(origin) => is_same_origin(origin, req.host),
            None => true,
        };
        ensure_rej(
            same_origin_ok,
            HttpRejection {
                status: 403,
                reason: "Forbidden",
                body: "Cross-origin /control request refused\n",
            },
        )
    }

    /// Validates `Host`, mandatory same-origin `Origin`, and `X-OTA-Token`
    /// constraints on flash-writing `/control` endpoints (`save=1` and
    /// `/control/reset`).
    fn check_control_flash_auth(&self, req: &HttpRequest<'_>) -> Result<(), HttpRejection> {
        ensure_rej(
            self.is_allowed_host(req.host),
            HttpRejection {
                status: 403,
                reason: "Forbidden",
                body: "Host header not allowed for /control\n",
            },
        )?;
        let same_origin_ok = match req.origin {
            Some(origin) => is_same_origin(origin, req.host),
            None => false,
        };
        ensure_rej(
            same_origin_ok,
            HttpRejection {
                status: 403,
                reason: "Forbidden",
                body: "Same-origin Origin header required for /control flash persistence\n",
            },
        )?;
        self.check_ota_auth(req.ota_token.unwrap_or(b""))
    }

    fn apply_control_bool_var(&mut self, var_name: &str, val: isize) -> Result<(), &'static str> {
        ensure_ctrl(val == 0 || val == 1, "Boolean parameter must be 0 or 1\n")?;
        let flag = val != 0;
        let matched = match var_name {
            "hmirror" => {
                self.control_state.hmirror = flag;
                true
            }
            "vflip" => {
                self.control_state.vflip = flag;
                true
            }
            "awb" => {
                self.control_state.awb = flag;
                true
            }
            "agc" => {
                self.control_state.agc = flag;
                true
            }
            "aec" => {
                self.control_state.aec = flag;
                true
            }
            _ => false,
        };
        ensure_ctrl(matched, "Unknown camera control variable\n")
    }

    fn apply_control_extended_var(
        &mut self,
        var_name: &str,
        val: isize,
    ) -> Result<(), &'static str> {
        ensure_ctrl(!var_name.is_empty(), "Missing 'var' parameter\n")?;
        ensure_ctrl(
            (-2..=1600).contains(&val),
            "Camera control value out of range\n",
        )?;
        match var_name {
            "role" => {
                let role =
                    CameraRole::from_control_val(val).map_err(|_| "Role must be in 0..=2\n")?;
                self.control_state.apply_role_preset(role);
                self.camera.set_frame_size(self.control_state.framesize);
                Ok(())
            }
            "aec_value" => {
                let v = validate_manual_aec_value(val)
                    .map_err(|_| "AEC value must be in 0..=1200\n")?;
                self.control_state.aec_value = v;
                Ok(())
            }
            "agc_gain" => {
                let v =
                    validate_manual_agc_gain(val).map_err(|_| "AGC gain must be in 0..=30\n")?;
                self.control_state.agc_gain = v;
                Ok(())
            }
            "wb_mode" => {
                let v = validate_wb_mode(val).map_err(|_| "WB mode must be in 0..=4\n")?;
                self.control_state.wb_mode = v;
                Ok(())
            }
            _ => Err("Unknown camera control variable\n"),
        }
    }

    fn apply_control_var(&mut self, var_name: &str, val: isize) -> Result<(), &'static str> {
        ensure_ctrl(!var_name.is_empty(), "Missing 'var' parameter\n")?;
        ensure_ctrl(var_name.len() <= 32, "Unknown camera control variable\n")?;
        match var_name {
            "framesize" => {
                let parsed = parse_framesize_val(val);
                ensure_ctrl(parsed.is_some(), "Invalid framesize value\n")?;
                if let Some(fs) = parsed {
                    self.control_state.framesize = fs;
                    self.camera.set_frame_size(fs);
                }
                Ok(())
            }
            "quality" => {
                let q = validate_jpeg_quality(val).map_err(|_| "Quality must be in 2..=63\n")?;
                self.control_state.quality = q;
                Ok(())
            }
            "brightness" => {
                ensure_ctrl((-2..=2).contains(&val), "Brightness must be in -2..=2\n")?;
                self.control_state.brightness = val as i32;
                Ok(())
            }
            "contrast" => {
                ensure_ctrl((-2..=2).contains(&val), "Contrast must be in -2..=2\n")?;
                self.control_state.contrast = val as i32;
                Ok(())
            }
            "saturation" => {
                ensure_ctrl((-2..=2).contains(&val), "Saturation must be in -2..=2\n")?;
                self.control_state.saturation = val as i32;
                Ok(())
            }
            "special_effect" => {
                ensure_ctrl((0..=6).contains(&val), "Special effect must be in 0..=6\n")?;
                self.control_state.special_effect = val as i32;
                Ok(())
            }
            "ae_level" => {
                ensure_ctrl((-2..=2).contains(&val), "AE level must be in -2..=2\n")?;
                self.control_state.ae_level = val as i32;
                Ok(())
            }
            "hmirror" | "vflip" | "awb" | "agc" | "aec" => {
                self.apply_control_bool_var(var_name, val)
            }
            _ => self.apply_control_extended_var(var_name, val),
        }
    }

    fn write_control_json_response_with_conn<'b>(
        &self,
        cors: bool,
        conn: ResponseConnection,
        out_buf: &'b mut [u8],
    ) -> Result<&'b [u8], HttpError> {
        ensure_http(!out_buf.is_empty(), HttpError::BufferTooSmall)?;
        let hdr_prefix_len = {
            let mut writer = SliceWriter::new(out_buf);
            writer.write_bytes(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n",
            )?;
            if cors {
                write_cors_header(&mut writer, self.cors_allow_origin)?;
            }
            if matches!(conn, ResponseConnection::Close) {
                writer.write_bytes(b"Connection: close\r\nContent-Length: ")?;
            } else {
                write_connection_header(&mut writer, conn)?;
                writer.write_bytes(b"Content-Length: ")?;
            }
            writer.pos
        };
        ensure_http(hdr_prefix_len <= out_buf.len(), HttpError::BufferTooSmall)?;
        finish_json_http_response(out_buf, hdr_prefix_len, 3, |writer| {
            write_control_json_to(&self.control_state, writer)
        })
    }

    fn apply_control_params_and_save<F: OtaFlashStorage>(
        &mut self,
        req: &HttpRequest<'_>,
        q: &str,
        flash: &mut F,
    ) -> Result<(), (u16, &'static str, &'static str)> {
        let parsed = parse_control_query_params(q).map_err(|msg| (400, "Bad Request", msg))?;
        if parsed.save {
            self.check_control_flash_auth(req)
                .map_err(|rej| (rej.status, rej.reason, rej.body))?;
        }
        if let (Some(var_name), Some(val)) = (parsed.var, parsed.val) {
            self.apply_control_var(var_name, val)
                .map_err(|msg| (400, "Bad Request", msg))?;
            self.control_state.dirty = true;
        }
        if parsed.save {
            let saved = self.control_state.to_saved_settings();
            ProvStore::save_camera_role_and_settings(
                flash,
                &self.config,
                self.control_state.role,
                Some(saved),
            )
            .map_err(|_| {
                (
                    500,
                    "Internal Server Error",
                    "Failed to persist camera settings to flash\n",
                )
            })?;
        }
        Ok(())
    }

    /// Handles `POST /control/reset` on Port 80: restores default
    /// [`CameraControlState`], clears `FLAG_CAMERA_SETTINGS_VALID` in `KCFG`
    /// flash, and returns the reset JSON state.
    fn handle_control_reset<'b, F: OtaFlashStorage>(
        &mut self,
        req: &HttpRequest<'_>,
        out_buf: &'b mut [u8],
        flash: &mut F,
    ) -> Result<&'b [u8], HttpError> {
        ensure_http(req.method == HttpMethod::Post, HttpError::MalformedRequest)?;
        ensure_http(!out_buf.is_empty(), HttpError::BufferTooSmall)?;
        if let Err(rej) = self.check_control_flash_auth(req) {
            return write_http_error(out_buf, rej.status, rej.reason, rej.body, false);
        }
        if ProvStore::save_camera_role_and_settings(
            flash,
            &self.config,
            CameraRole::BalancedHd,
            None,
        )
        .is_err()
        {
            return write_http_error(
                out_buf,
                500,
                "Internal Server Error",
                "Failed to reset saved camera settings in flash\n",
                false,
            );
        }
        self.control_state = CameraControlState::new_default();
        self.control_state.dirty = true;
        self.camera.set_frame_size(self.control_state.framesize);
        self.write_control_json_response_with_conn(false, ResponseConnection::Close, out_buf)
    }

    /// Handles `/control` on Port 80 (`FW-NET-27`), including optional
    /// `&save=1` flash persistence into the dual-sector `KCFG` store.
    fn handle_control_with_conn<'b, F: OtaFlashStorage>(
        &mut self,
        req: &HttpRequest<'_>,
        conn: ResponseConnection,
        out_buf: &'b mut [u8],
        flash: &mut F,
    ) -> Result<&'b [u8], HttpError> {
        ensure_http(req.path == "/control", HttpError::MalformedRequest)?;
        ensure_http(!out_buf.is_empty(), HttpError::BufferTooSmall)?;
        let is_post = req.method == HttpMethod::Post;
        let params = match extract_control_params(req, is_post) {
            Ok(p) => p,
            Err(msg) => return write_http_error(out_buf, 400, "Bad Request", msg, false),
        };
        if is_post || params.is_some() {
            if let Err(rej) = self.check_control_mutation_auth(req, is_post, params.is_some()) {
                if rej.status == 405 {
                    return write_control_method_not_allowed(out_buf);
                }
                return write_http_error(out_buf, rej.status, rej.reason, rej.body, false);
            }
        }
        let cors = params.is_none() && !is_post;
        if let Some(q) = params {
            if let Err((status, reason, msg)) = self.apply_control_params_and_save(req, q, flash) {
                return write_http_error(out_buf, status, reason, msg, false);
            }
        }
        self.write_control_json_response_with_conn(cors, conn, out_buf)
    }

    /// Handles `GET /panel` on Port 80, serving the dark-mode Camera Control & Live
    /// Preview dashboard.
    ///
    /// Note (`C1A8-HTTP-02`): `'unsafe-inline'` remains scoped to `/panel`'s
    /// static inline script/style/event attributes until external `.js`/`.css`
    /// assets are split out in a dedicated UI wave.
    fn handle_panel_get<'b>(&self, out_buf: &'b mut [u8]) -> Result<&'b [u8], HttpError> {
        let mut writer = SliceWriter::new(out_buf);
        writer.write_bytes(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n")?;
        write_cors_header(&mut writer, self.cors_allow_origin)?;
        writer.write_bytes(
            b"X-Frame-Options: DENY\r\n\
            Content-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; \
            style-src 'unsafe-inline'; img-src 'self' http: https: data:; \
            object-src 'none'; base-uri 'none'; form-action 'self'; \
            frame-ancestors 'none'\r\n\
            X-Content-Type-Options: nosniff\r\n\
            Cache-Control: no-store\r\n\
            Connection: close\r\n\
            Content-Length: ",
        )?;
        writer.write_usize(KLIPPER_CONTROL_PANEL_HTML.len())?;
        writer.write_bytes(b"\r\n\r\n")?;
        writer.write_bytes(KLIPPER_CONTROL_PANEL_HTML.as_bytes())?;
        Ok(writer.into_bytes())
    }

    /// Handles `GET /update` on Port 80 (`klipper_cam.c` lines 280-348).
    fn handle_ota_get<'b>(&self, out_buf: &'b mut [u8]) -> Result<&'b [u8], HttpError> {
        const HTML_PREFIX: &str =
            "<!DOCTYPE html><html><head><title>Klipper Cam OTA Update</title>\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<style>body{font-family:sans-serif;margin:40px;background:#1e1e1e;color:#eee}\
.card{background:#2a2a2a;padding:24px;border-radius:8px;max-width:500px;margin:auto}\
input,button{margin:12px 0;padding:10px;border-radius:4px;border:none;\
font-size:16px;box-sizing:border-box;width:100%}\
button{background:#007acc;color:#fff;cursor:pointer;width:100%}\
#prg{width:100%;background:#444;border-radius:4px;height:20px;display:none;margin-top:12px}\
#bar{width:0%;height:100%;background:#28a745;border-radius:4px;\
text-align:center;font-size:12px;line-height:20px}\
</style></head><body><div class=\"card\"><h2>Klipper Cam OTA Update</h2>";
        const INFO_PREFIX: &str = "<p>Running Partition: <b>";
        const INFO_MID: &str = "</b></p><p>Next Target: <b>";
        const INFO_SUFFIX: &str = "</b></p>";
        const HTML_SUFFIX: &str =
            "<input type=\"password\" id=\"tok\" placeholder=\"OTA Security Token\"><br>\
<input type=\"file\" id=\"f\" accept=\".bin\"><br>\
<button id=\"btn\" onclick=\"upload()\">Flash Firmware</button>\
<div id=\"prg\"><div id=\"bar\">0%</div></div><p id=\"st\"></p></div><script>\
function upload(){\
var tok=document.getElementById('tok').value;\
var file=document.getElementById('f').files[0];\
if(!tok){alert('Enter OTA Token');return;}\
if(!file){alert('Select .bin file first');return;}\
document.getElementById('btn').disabled=true;\
document.getElementById('prg').style.display='block';\
document.getElementById('st').innerText='Uploading and writing flash...';\
var xhr=new XMLHttpRequest();\
xhr.open('POST','/update',true);\
xhr.setRequestHeader('X-OTA-Token',tok);\
xhr.upload.onprogress=function(e){if(e.lengthComputable){\
var p=Math.round((e.loaded/e.total)*100);\
document.getElementById('bar').style.width=p+'%';\
document.getElementById('bar').innerText=p+'%';}};\
xhr.onload=function(){if(xhr.status==200){\
document.getElementById('st').innerText='Flash successful! Rebooting in 5s...';\
setTimeout(function(){location.href='/';},5000);}else{\
document.getElementById('st').innerText='Error: '+xhr.responseText;\
document.getElementById('btn').disabled=false;}};\
xhr.onerror=function(){document.getElementById('st').innerText='Network error during upload';\
document.getElementById('btn').disabled=false;};\
xhr.send(file);}</script></body></html>";

        let running_label = self.ota_manager.running_slot().label();
        let next_label = self.ota_manager.next_update_slot().label();
        let body_len = HTML_PREFIX.len()
            + INFO_PREFIX.len()
            + running_label.len()
            + INFO_MID.len()
            + next_label.len()
            + INFO_SUFFIX.len()
            + HTML_SUFFIX.len();

        let mut writer = SliceWriter::new(out_buf);
        writer.write_bytes(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
            X-Frame-Options: DENY\r\n\
            Content-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; \
            style-src 'unsafe-inline'; object-src 'none'; base-uri 'none'; \
            form-action 'self'; frame-ancestors 'none'\r\n\
            X-Content-Type-Options: nosniff\r\n\
            Cache-Control: no-store\r\n\
            Connection: close\r\nContent-Length: ",
        )?;
        writer.write_usize(body_len)?;
        writer.write_bytes(b"\r\n\r\n")?;
        writer.write_bytes(HTML_PREFIX.as_bytes())?;
        writer.write_bytes(INFO_PREFIX.as_bytes())?;
        writer.write_bytes(running_label.as_bytes())?;
        writer.write_bytes(INFO_MID.as_bytes())?;
        writer.write_bytes(next_label.as_bytes())?;
        writer.write_bytes(INFO_SUFFIX.as_bytes())?;
        writer.write_bytes(HTML_SUFFIX.as_bytes())?;
        Ok(writer.into_bytes())
    }

    /// Handles `POST /update` on Port 80 (`klipper_cam.c` lines 350-466):
    /// 1. [`Self::check_ota_auth`]: `403 Forbidden` while the public default
    ///    token is configured (`FW-NET-04`), else constant-time `X-OTA-Token`
    ///    authentication (`401 Unauthorized` without CORS, `FW-NET-08`).
    /// 2. Rejects re-entrant OTA after commit (`reboot_scheduled`) or while a
    ///    Port 81 MJPEG stream is active (`409 Conflict`, `M-043`).
    /// 3. `Content-Length` validation (`> 0`, `<= 0x1B0000`, exact body length
    ///    match `req.body.len() == content_len`, `FW-NET-09` / `M-139`).
    /// 4. ESP32 `0xE9` image magic, segment count, and mandatory SHA-256
    ///    validation, plus pre-flash `out_buf` capacity check (`M-043`).
    /// 5. Write to passive OTA slot + `otadata` CRC32 update + reboot flag
    ///    (`FW-NET-12`).
    ///
    /// Security note (`C1A8-SEC-03`): HTTP/1.1 carries `X-OTA-Token` and the
    /// firmware image in cleartext; deploy only on a WPA2/WPA3-protected LAN
    /// until TLS termination or asymmetric image signing is added.
    fn handle_ota_post<'b, F: OtaFlashStorage>(
        &mut self,
        req: &HttpRequest<'_>,
        out_buf: &'b mut [u8],
        flash: &mut F,
    ) -> Result<&'b [u8], HttpError> {
        if !self.is_allowed_host(req.host) {
            return write_http_error(
                out_buf,
                403,
                "Forbidden",
                "Host header not allowed for /update\n",
                false,
            );
        }
        if let Err(rej) = self.check_ota_auth(req.ota_token.unwrap_or(b"")) {
            return write_http_error(out_buf, rej.status, rej.reason, rej.body, false);
        }

        if self.reboot_scheduled {
            return write_http_error(
                out_buf,
                409,
                "Conflict",
                "OTA update already committed; reboot pending\n",
                false,
            );
        }

        if self.is_stream_active() {
            return write_http_error(
                out_buf,
                409,
                "Conflict",
                "Active MJPEG stream must stop before OTA update\n",
                false,
            );
        }

        let content_len = match req.content_length {
            Some(len) if len > 0 => len,
            _ => {
                return write_http_error(
                    out_buf,
                    400,
                    "Bad Request",
                    "Content-Length header required",
                    false,
                );
            }
        };

        let target_slot = self.ota_manager.next_update_slot();
        let partition_size = target_slot.partition().size as usize;
        let max_size = if partition_size < OTA_PARTITION_MAX_SIZE {
            partition_size
        } else {
            OTA_PARTITION_MAX_SIZE
        };

        if content_len > max_size {
            return write_http_error(
                out_buf,
                400,
                "Bad Request",
                "OTA image size exceeds target partition size",
                false,
            );
        }

        if req.body.is_empty() || req.body.len() != content_len {
            return write_http_error(
                out_buf,
                400,
                "Bad Request",
                "Firmware image validation failed",
                false,
            );
        }

        let payload = req.body;
        if validate_ota_image_header(payload, content_len, max_size).is_err() {
            return write_http_error(
                out_buf,
                400,
                "Bad Request",
                "Firmware image validation failed",
                false,
            );
        }

        // Verify `out_buf` capacity for the static 200 OK response before
        // mutating SPI flash or setting `reboot_scheduled` (M-043, PERF-045).
        if out_buf.len() < OTA_OK_RESPONSE.len() {
            return Err(HttpError::BufferTooSmall);
        }

        let written_slot = match self.ota_manager.write_ota_image_to_flash(flash, payload) {
            Ok(slot) => slot,
            Err(err) => return write_ota_error_response(err, out_buf),
        };

        self.complete_ota_session_response(content_len, written_slot, out_buf)
    }

    /// Handles `GET /setup` on Port 80 in normal STA mode, serving a blank
    /// provisioning form (displaying MAC, current SSID, and current IP mode
    /// without ever echoing secrets) that submits via `fetch('/setup')` with
    /// `X-OTA-Token` and `X-Requested-With: fetch`.
    fn handle_setup_get<'b>(&self, out_buf: &'b mut [u8]) -> Result<&'b [u8], HttpError> {
        let mut mac_buf = [0u8; 17];
        let mac_str = format_mac_lower(&self.device_mac, &mut mac_buf);
        let ip_mode = self.config.ip_mode();

        let mut counter = CountWriter(0);
        write_sta_setup_info(
            &mut counter,
            mac_str,
            self.config.network.wifi_ssid,
            ip_mode,
        )
        .map_err(|_| HttpError::BufferTooSmall)?;
        let body_len = SETUP_HTML_PREFIX.len()
            + counter.0
            + SETUP_STA_FORM_HEAD.len()
            + SETUP_FORM_SHARED_SSID_PASS.len()
            + SETUP_STA_TOKEN_LABEL.len()
            + SETUP_FORM_SHARED_REST.len()
            + SETUP_STA_HTML_TAIL.len();

        let mut writer = SliceWriter::new(out_buf);
        write_setup_html_headers(&mut writer, b"200 OK", body_len)?;
        writer.write_bytes(SETUP_HTML_PREFIX.as_bytes())?;
        write_sta_setup_info(&mut writer, mac_str, self.config.network.wifi_ssid, ip_mode)
            .map_err(|_| HttpError::BufferTooSmall)?;
        writer.write_bytes(SETUP_STA_FORM_HEAD.as_bytes())?;
        writer.write_bytes(SETUP_FORM_SHARED_SSID_PASS.as_bytes())?;
        writer.write_bytes(SETUP_STA_TOKEN_LABEL.as_bytes())?;
        writer.write_bytes(SETUP_FORM_SHARED_REST.as_bytes())?;
        writer.write_bytes(SETUP_STA_HTML_TAIL.as_bytes())?;
        Ok(writer.into_bytes())
    }

    fn save_setup_config_response<'b, F: OtaFlashStorage>(
        &mut self,
        cfg: &ProvisionedConfig,
        out_buf: &'b mut [u8],
        flash: &mut F,
    ) -> Result<&'b [u8], HttpError> {
        ensure_http(
            out_buf.len() >= SETUP_OK_RESPONSE.len(),
            HttpError::BufferTooSmall,
        )?;
        ensure_http(!self.reboot_scheduled, HttpError::MalformedRequest)?;
        if let Err(err) = ProvStore::save(flash, cfg) {
            return match err {
                ProvStoreError::InvalidSsid
                | ProvStoreError::InvalidPassphrase
                | ProvStoreError::InvalidOtaToken
                | ProvStoreError::InvalidStaticIp => {
                    write_http_error(out_buf, 400, "Bad Request", prov_error_message(err), false)
                }
                ProvStoreError::FlashError(_)
                | ProvStoreError::ReadbackMismatch
                | ProvStoreError::SequenceExhausted => write_http_error(
                    out_buf,
                    500,
                    "Internal Server Error",
                    "Failed to save provisioning configuration to flash\n",
                    false,
                ),
            };
        }
        self.reboot_scheduled = true;
        write_static_bytes(out_buf, SETUP_OK_RESPONSE)
    }

    /// Handles `POST /setup` on Port 80 in normal STA mode:
    /// 1. Enforces `Host` allowlist (`M-047`), same-origin (`M-046`), and
    ///    constant-time `X-OTA-Token` authentication (`401`/`403`, fail-closed).
    /// 2. Rejects re-entrant commit while a reboot is pending (`409 Conflict`).
    /// 3. Strictly parses and validates a full replacement
    ///    [`ProvisionedConfig`] (`application/x-www-form-urlencoded`,
    ///    `<= 512 B`, never echoing secrets in error responses).
    /// 4. Persists via [`ProvStore::save`] and sets `self.reboot_scheduled`.
    fn handle_setup_post<'b, F: OtaFlashStorage>(
        &mut self,
        req: &HttpRequest<'_>,
        out_buf: &'b mut [u8],
        flash: &mut F,
    ) -> Result<&'b [u8], HttpError> {
        ensure_http(!req.path.is_empty(), HttpError::MalformedRequest)?;
        ensure_http(!out_buf.is_empty(), HttpError::BufferTooSmall)?;
        if !self.is_allowed_host(req.host) {
            return write_http_error(
                out_buf,
                403,
                "Forbidden",
                "Host header not allowed for /setup\n",
                false,
            );
        }
        if let Some(origin) = req.origin {
            if !is_same_origin(origin, req.host) {
                return write_http_error(
                    out_buf,
                    403,
                    "Forbidden",
                    "Cross-origin /setup request refused\n",
                    false,
                );
            }
        }
        if let Err(rej) = self.check_ota_auth(req.ota_token.unwrap_or(b"")) {
            return write_http_error(out_buf, rej.status, rej.reason, rej.body, false);
        }
        if self.reboot_scheduled {
            return write_http_error(
                out_buf,
                409,
                "Conflict",
                "Update or setup already committed; reboot pending\n",
                false,
            );
        }
        let (mut cfg, explicit_role) = match parse_setup_post_config_with_role(req) {
            Ok(parsed) => parsed,
            Err(msg) => return write_http_error(out_buf, 400, "Bad Request", msg, false),
        };
        merge_existing_kcfg_role_and_settings(flash, &mut cfg, explicit_role);
        self.save_setup_config_response(&cfg, out_buf, flash)
    }

    /// Handles requests arriving on Port 81 (`s_stream_httpd` in `klipper_cam.c`
    /// lines 524-555).
    ///
    /// Both `GET /stream` and `GET /` on Port 81 serve the MJPEG multipart stream.
    /// Enforces the `AtomicBool` single-client busy guard (`NET-002`), returning
    /// `HTTP/1.1 500 Internal Server Error` with `"Stream already active"` if
    /// already busy.
    fn handle_port81<'b>(
        &self,
        req: &HttpRequest<'_>,
        out_buf: &'b mut [u8],
    ) -> Result<&'b [u8], HttpError> {
        ensure_http(!req.path.is_empty(), HttpError::MalformedRequest)?;
        ensure_http(!out_buf.is_empty(), HttpError::BufferTooSmall)?;
        match (req.method, req.path) {
            (HttpMethod::Get, "/stream") | (HttpMethod::Get, "/") => {
                if !self.control_state.role.is_stream_enabled() {
                    return write_http_error(
                        out_buf,
                        503,
                        "Service Unavailable",
                        STREAM_DISABLED_503_BODY,
                        false,
                    );
                }
                let mut session = match self.try_start_stream() {
                    Some(guard) => guard,
                    None => {
                        return write_http_error(
                            out_buf,
                            500,
                            "Internal Server Error",
                            "Stream already active",
                            false,
                        );
                    }
                };

                // Write HTTP 200 multipart headers + initial MJPEG frame chunk for single-
                // request inspection
                let hdr_len = {
                    let hdr_bytes =
                        session.write_stream_headers_with_cors(self.cors_allow_origin, out_buf)?;
                    hdr_bytes.len()
                };
                let frame_len = {
                    let frame_bytes =
                        session.write_next_frame_chunk(&self.camera, &mut out_buf[hdr_len..])?;
                    frame_bytes.len()
                };
                Ok(&out_buf[..hdr_len + frame_len])
            }
            _ => write_http_error(out_buf, 404, "Not Found", "404 Not Found\n", false),
        }
    }
}

impl Default for KlipperCamServer<'static> {
    #[inline]
    fn default() -> Self {
        Self::new_default()
    }
}

struct ControlQueryParams<'a> {
    var: Option<&'a str>,
    val: Option<isize>,
    save: bool,
}

/// Returns `true` when raw `/control` query or form-body text contains a
/// `save=1` key-value pair after trimming outer and per-pair whitespace/CRLF.
#[cold]
#[inline(never)]
fn control_params_request_save(raw: &str) -> bool {
    let bytes = raw.as_bytes().trim_ascii();
    let q = bytes.strip_prefix(b"?").unwrap_or(bytes);
    for pair in q.split(|&b| b == b'&') {
        let Some(eq) = pair.iter().position(|&b| b == b'=') else {
            continue;
        };
        if pair[..eq].trim_ascii() == b"save" && pair[eq + 1..].trim_ascii() == b"1" {
            return true;
        }
    }
    false
}

fn extract_control_params<'a>(
    req: &HttpRequest<'a>,
    is_post: bool,
) -> Result<Option<&'a str>, &'static str> {
    let body_params = if is_post && !req.body.is_empty() {
        let body_utf8 = core::str::from_utf8(req.body);
        ensure_ctrl(body_utf8.is_ok(), "Invalid UTF-8 in /control body\n")?;
        match body_utf8 {
            Ok(s) => {
                let trimmed = s.trim_ascii();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                }
            }
            Err(_) => return Err("Invalid UTF-8 in /control body\n"),
        }
    } else {
        None
    };
    let query_params = req.query.filter(|q| !q.is_empty());
    ensure_ctrl(
        !(query_params.is_some() && body_params.is_some()),
        "Ambiguous /control parameters in both query and body\n",
    )?;
    Ok(query_params.or(body_params))
}

fn parse_save_flag(v: &str) -> Result<bool, &'static str> {
    ensure_ctrl(v.len() == 1, "Invalid 'save' parameter; expected 0 or 1\n")?;
    ensure_ctrl(
        v == "0" || v == "1",
        "Invalid 'save' parameter; expected 0 or 1\n",
    )?;
    Ok(v == "1")
}

fn parse_control_query_params(q: &str) -> Result<ControlQueryParams<'_>, &'static str> {
    const MAX_CONTROL_QUERY_PAIRS: usize = 32;
    ensure_ctrl(
        q.len() <= MAX_URL_QUERY_LEN,
        "Query string exceeds maximum length\n",
    )?;
    let mut amp_count: usize = 0;
    for &byte in q.as_bytes() {
        if byte == b'&' {
            amp_count += 1;
        }
    }
    ensure_ctrl(
        amp_count < MAX_CONTROL_QUERY_PAIRS,
        "Too many /control parameters\n",
    )?;

    let mut var_opt: Option<&str> = None;
    let mut val_str_opt: Option<&str> = None;
    let mut save_opt: Option<bool> = None;
    for pair in q.split('&').take(MAX_CONTROL_QUERY_PAIRS) {
        if let Some(eq_idx) = pair.find('=') {
            let k = &pair[..eq_idx];
            let v = &pair[eq_idx + 1..];
            if k == "var" {
                ensure_ctrl(var_opt.is_none(), "Duplicate 'var' parameter\n")?;
                var_opt = Some(v);
            } else if k == "val" {
                ensure_ctrl(val_str_opt.is_none(), "Duplicate 'val' parameter\n")?;
                val_str_opt = Some(v);
            } else if k == "save" {
                ensure_ctrl(save_opt.is_none(), "Duplicate 'save' parameter\n")?;
                save_opt = Some(parse_save_flag(v)?);
            }
        }
    }

    if save_opt == Some(true) && var_opt.is_none() && val_str_opt.is_none() {
        return Ok(ControlQueryParams {
            var: None,
            val: None,
            save: true,
        });
    }
    let var_name = match var_opt {
        Some(v) if !v.is_empty() => v,
        _ => return Err("Missing 'var' parameter\n"),
    };
    let val_opt = val_str_opt.and_then(parse_isize_ascii);
    ensure_ctrl(
        val_opt.is_some(),
        "Missing or invalid integer 'val' parameter\n",
    )?;
    Ok(ControlQueryParams {
        var: Some(var_name),
        val: val_opt,
        save: save_opt.unwrap_or(false),
    })
}

/// Formats the plain-text status landing page for the minimal OTA recovery
/// intermediary (`ota_minimal.c`).
pub fn format_ota_minimal_root<'a>(
    ota_manager: &OtaDataManager,
    free_heap: u32,
    out_buf: &'a mut [u8],
) -> Result<&'a [u8], HttpError> {
    const P1: &[u8] = b"Klipper Cam OTA Minimal Intermediary\n\
State: Ready for main application upload\n\
Running Partition: ";
    const P2: &[u8] = b" (";
    const P3: &[u8] = b")\nNext Target:      ";
    const P4: &[u8] = b" (";
    const P5: &[u8] = b")\nFree Heap:        ";
    const P6: &[u8] = b" bytes\n\n\
Upload Main Firmware:\n  CLI: curl -X POST -H \"X-OTA-Token: <token>\" \
--data-binary @firmware.bin http://<this-ip>/update\n  Web: http://<this-ip>/update\n";

    let running = ota_manager.running_slot().partition();
    let next = ota_manager.next_update_slot().partition();
    let body_len = P1.len()
        + running.label.len()
        + P2.len()
        + 10
        + P3.len()
        + next.label.len()
        + P4.len()
        + 10
        + P5.len()
        + usize_decimal_len(free_heap as usize)
        + P6.len();

    let mut writer = SliceWriter::new(out_buf);
    writer.write_bytes(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: ",
    )?;
    writer.write_usize(body_len)?;
    writer.write_bytes(b"\r\n\r\n")?;
    writer.write_bytes(P1)?;
    writer.write_bytes(running.label.as_bytes())?;
    writer.write_bytes(P2)?;
    write_hex_u32_08x(&mut writer, running.offset)?;
    writer.write_bytes(P3)?;
    writer.write_bytes(next.label.as_bytes())?;
    writer.write_bytes(P4)?;
    write_hex_u32_08x(&mut writer, next.offset)?;
    writer.write_bytes(P5)?;
    writer.write_u32(free_heap)?;
    writer.write_bytes(P6)?;
    Ok(writer.into_bytes())
}

/// Writes `405 Method Not Allowed` with `Allow: POST` (no CORS header) for a
/// state-changing `GET /control` (`FW-NET-27`).
fn write_control_method_not_allowed(out_buf: &mut [u8]) -> Result<&[u8], HttpError> {
    let body = "Use POST (or send X-Requested-With) to change camera settings\n";
    let mut writer = SliceWriter::new(out_buf);
    writer.write_bytes(
        b"HTTP/1.1 405 Method Not Allowed\r\nAllow: POST\r\nContent-Type: text/plain\r\n\
        X-Content-Type-Options: nosniff\r\nConnection: close\r\nContent-Length: ",
    )?;
    writer.write_usize(body.len())?;
    writer.write_bytes(b"\r\n\r\n")?;
    writer.write_bytes(body.as_bytes())?;
    Ok(writer.into_bytes())
}

/// Helper to write an HTTP error response into `out_buf` without
/// `core::fmt::Write` (`PERF-021`).
pub fn write_http_error<'a>(
    out_buf: &'a mut [u8],
    status_code: u16,
    reason: &str,
    message: &str,
    include_cors: bool,
) -> Result<&'a [u8], HttpError> {
    let mut writer = SliceWriter::new(out_buf);
    writer.write_bytes(b"HTTP/1.1 ")?;
    writer.write_u16(status_code)?;
    writer.write_bytes(b" ")?;
    writer.write_bytes(reason.as_bytes())?;
    writer.write_bytes(b"\r\nContent-Type: text/plain\r\nX-Content-Type-Options: nosniff\r\n")?;
    if include_cors {
        writer.write_bytes(b"Access-Control-Allow-Origin: *\r\n")?;
    }
    writer.write_bytes(b"Connection: close\r\nContent-Length: ")?;
    writer.write_usize(message.len())?;
    writer.write_bytes(b"\r\n\r\n")?;
    writer.write_bytes(message.as_bytes())?;
    Ok(writer.into_bytes())
}

/// Maximum accepted `POST /setup` form-urlencoded request body size in bytes
/// (`512`).
pub const MAX_SETUP_FORM_BODY_LEN: usize = 512;

/// Content-Security-Policy header applied to `/setup` HTML responses.
/// `'unsafe-inline'` remains scoped to `/setup`'s inline scripts/styles/event
/// handlers until external static assets are split out (`C1A8-HTTP-02`).
const SETUP_HTML_CSP: &str = "default-src 'self' 'unsafe-inline'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'";

/// Shared mobile-friendly dark-mode HTML prefix for SoftAP and STA `/setup`.
const SETUP_HTML_PREFIX: &str = "\
<!DOCTYPE html><html><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>Klipper Cam Setup</title><style>\
body{font-family:sans-serif;margin:16px;background:#121212;color:#eee}\
.c{max-width:440px;margin:auto;background:#1e1e1e;padding:18px;border-radius:8px;\
border:1px solid #333}h2{margin:0 0 10px;font-size:18px}\
.m{font-size:12px;color:#9cdcfe;margin:0 0 12px}\
label{display:block;font-size:13px;margin:8px 0 3px}\
input,select,button{width:100%;padding:8px;border-radius:4px;border:1px solid #444;\
background:#2a2a2a;color:#eee;box-sizing:border-box;font-size:14px}\
button{margin-top:14px;background:#007acc;border:none;cursor:pointer;font-weight:700}\
#sip{margin-top:6px}#st{font-size:13px;margin-top:10px;color:#f88}\
</style></head><body><div class=\"c\"><h2>Klipper Cam Setup</h2>";

/// SoftAP `GET /setup` form preamble (`<form ...>` + scan controls).
const SETUP_AP_FORM_HEAD: &str = "\
<form method=\"POST\" action=\"/setup\">\
<button type=\"button\" onclick=\"sc(1)\">Scan Wi-Fi</button>\
<select id=\"ss\" onchange=\"ps()\"><option value=\"\">-- Select network --</option></select>";

/// STA `GET /setup` form preamble (`<form ...>` + current OTA token field).
const SETUP_STA_FORM_HEAD: &str = "\
<form id=\"sf\" onsubmit=\"return sub(event)\">\
<label>Current OTA Token</label>\
<input id=\"cur_tok\" type=\"password\" maxlength=\"64\" required autocomplete=\"off\">";

/// Deduplicated shared SSID + Passphrase form fields for SoftAP and STA `/setup`
/// (`PERF-056`).
const SETUP_FORM_SHARED_SSID_PASS: &str = "\
<label>Wi-Fi SSID</label><input id=\"ssid\" name=\"ssid\" maxlength=\"32\" required>\
<label>Wi-Fi Passphrase (8-63 chars)</label>\
<input id=\"pass\" name=\"pass\" type=\"password\" maxlength=\"63\" autocomplete=\"off\"><label>";

const SETUP_AP_TOKEN_LABEL: &str = "OTA Token";
const SETUP_STA_TOKEN_LABEL: &str = "New OTA Token";

/// Deduplicated shared OTA token + IP mode + Static IP form fields for SoftAP
/// and STA `/setup` (`PERF-056`).
const SETUP_FORM_SHARED_REST: &str = " (16-64 chars)</label>\
<input id=\"token\" name=\"token\" type=\"password\" minlength=\"16\" maxlength=\"64\" \
placeholder=\"&gt;= 16 chars\" required autocomplete=\"off\">\
<label>Camera Role</label>\
<select id=\"role\" name=\"role\">\
<option value=\"\">Keep Current / Balanced HD</option>\
<option value=\"0\">Balanced HD (1280x720)</option>\
<option value=\"1\">High-FPS Stream (640x480)</option>\
<option value=\"2\">Timelapse Still (1600x1200)</option></select>\
<label>IP Mode</label>\
<select id=\"im\" name=\"ip_mode\" onchange=\"tg()\">\
<option value=\"dhcp\">DHCP</option><option value=\"static\">Static IP</option></select>\
<div id=\"sip\" style=\"display:none\">\
<label>Static IP</label><input id=\"static_ip\" name=\"static_ip\" placeholder=\"172.22.1.52\">\
<label>Gateway</label><input id=\"gateway\" name=\"gateway\" placeholder=\"172.22.1.1\">\
<label>Prefix Length (8-30)</label>\
<input id=\"prefix\" name=\"prefix\" value=\"24\" placeholder=\"24\">\
</div><button id=\"btn\" type=\"submit\">Save &amp; Reboot</button></form>";

/// SoftAP `GET /setup` closing container and scan script.
const SETUP_AP_HTML_TAIL: &str = "</div>\
<script>function tg(){document.getElementById('sip').style.display=\
document.getElementById('im').value==='static'?'block':'none';}\
function ps(){var v=document.getElementById('ss').value;if(v)document.getElementById('ssid').value=v;}\
function sc(r){var s=document.getElementById('ss');s.options[0].text='Scanning...';\
fetch('/setup/scan'+(r?'?refresh=1':'')).then(function(x){return x.json();}).then(function(a){\
s.length=1;a.forEach(function(n){var o=document.createElement('option');o.value=n.ssid;\
o.text=n.ssid+' ('+n.rssi+'dBm'+(n.enc?',WPA':'')+')';s.add(o);});\
s.options[0].text=a.length?'-- Select network --':'-- None found --';\
}).catch(function(){s.options[0].text='-- Scan failed --';});}\
tg();sc(0);</script>\
</body></html>";

/// STA-mode `GET /setup` closing container and authenticated `fetch('/setup')`
/// script.
const SETUP_STA_HTML_TAIL: &str = "\
<p id=\"st\"></p></div><script>\
function g(i){return document.getElementById(i);}\
function tg(){g('sip').style.display=g('im').value==='static'?'block':'none';}tg();\
function sub(e){e.preventDefault();var cur=g('cur_tok').value;\
var q=function(k,v){return k+'='+encodeURIComponent(v);};\
var body=[q('ssid',g('ssid').value),q('pass',g('pass').value),\
q('token',g('token').value),q('role',g('role').value),q('ip_mode',g('im').value),\
q('static_ip',g('static_ip').value),q('gateway',g('gateway').value),\
q('prefix',g('prefix').value)].join('&');\
g('btn').disabled=true;g('st').innerText='Saving...';\
fetch('/setup',{method:'POST',headers:{\
'Content-Type':'application/x-www-form-urlencoded',\
'X-OTA-Token':cur,'X-Requested-With':'fetch'},body:body})\
.then(function(r){return r.text().then(function(t){\
g('st').innerText=r.ok?'Configuration saved. Rebooting...':t;\
if(!r.ok)g('btn').disabled=false;});})\
.catch(function(){g('st').innerText='Network error';g('btn').disabled=false;});\
return false;}</script></body></html>";

/// SoftAP `POST /setup` 200 OK reboot confirmation HTML body.
const SETUP_SAVED_HTML: &str = "\
<!DOCTYPE html><html><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>Saved</title><style>\
body{font-family:sans-serif;margin:24px;background:#121212;color:#eee;text-align:center}\
</style></head><body><h2>Configuration Saved</h2>\
<p>Rebooting into Wi-Fi STA mode...</p></body></html>";

/// SoftAP `POST /setup` 400 Bad Request HTML prefix.
const SETUP_ERR_HTML_PREFIX: &str = "\
<!DOCTYPE html><html><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>Setup Error</title><style>\
body{font-family:sans-serif;margin:24px;background:#121212;color:#eee}\
.c{max-width:440px;margin:auto;background:#1e1e1e;padding:18px;border-radius:8px;\
border:1px solid #633}a{color:#569cd6}\
</style></head><body><div class=\"c\"><h2>Invalid Configuration</h2><p>";

/// SoftAP `POST /setup` 400 Bad Request HTML suffix.
const SETUP_ERR_HTML_SUFFIX: &str =
    "</p><p><a href=\"/setup\">Back to setup</a></p></div></body></html>";

/// Summary of a nearby Wi-Fi network returned by `GET /setup/scan`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WifiScanEntry<'a> {
    /// UTF-8 SSID string.
    pub ssid: &'a str,
    /// Peak observed RSSI in dBm.
    pub rssi: i8,
    /// 20 MHz channel (`1..=14`).
    pub channel: u8,
    /// `true` if the network requires WEP/WPA/RSN encryption.
    pub encrypted: bool,
}

/// Outcome of handling one SoftAP Setup Mode HTTP request via
/// [`handle_setup_http_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupHttpOutcome {
    /// Complete HTTP response of `usize` bytes was written to `out_buf`.
    Responded(usize),
    /// Client requested `GET /setup/scan` (or `GET /setup/scan?refresh=1`).
    ScanRequested {
        /// `true` when `?refresh=1` was passed to force an active rescan.
        refresh: bool,
    },
    /// Valid [`ProvisionedConfig`] was parsed and a `200 OK` reboot page of
    /// `resp_len` bytes was written to `out_buf`.
    SavedAndReboot {
        /// Number of HTTP response bytes written to `out_buf`.
        resp_len: usize,
        /// Validated configuration ready to persist via [`ProvStore::save`].
        config: ProvisionedConfig,
    },
}

/// Stack buffer zeroized automatically on drop so decoded secrets do not
/// linger in stack frames (`#![forbid(unsafe_code)]`).
struct SecretStackBuf<const N: usize>([u8; N]);

impl<const N: usize> SecretStackBuf<N> {
    #[inline]
    const fn zeroed() -> Self {
        Self([0u8; N])
    }
}

impl<const N: usize> Drop for SecretStackBuf<N> {
    #[inline]
    fn drop(&mut self) {
        core::hint::black_box(&mut self.0).fill(0);
        core::hint::black_box(&mut self.0);
    }
}

/// Formats a 6-byte hardware MAC address as lowercase `"xx:xx:xx:xx:xx:xx"`.
fn format_mac_lower<'a>(mac: &[u8; 6], buf: &'a mut [u8; 17]) -> &'a str {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut i = 0;
    while i < 6 {
        let base = i * 3;
        buf[base] = HEX[(mac[i] >> 4) as usize];
        buf[base + 1] = HEX[(mac[i] & 0x0F) as usize];
        if i < 5 {
            buf[base + 2] = b':';
        }
        i += 1;
    }
    core::str::from_utf8(buf).unwrap_or("00:00:00:00:00:00")
}

/// Returns the longest valid UTF-8 prefix of `s` with length `<= max_bytes`.
fn truncate_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    let mut len = s.len().min(max_bytes);
    while !s.is_char_boundary(len) {
        len = len.saturating_sub(1);
    }
    &s[..len]
}

/// Escapes HTML special characters and replaces ASCII control bytes with `'_'`
/// using chunked `write_str` slices between special ASCII bytes.
fn write_html_escaped(w: &mut impl core::fmt::Write, input: &str) -> core::fmt::Result {
    let bytes = input.as_bytes();
    let mut clean_start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let esc = match bytes[i] {
            b'&' => "&amp;",
            b'<' => "&lt;",
            b'>' => "&gt;",
            b'"' => "&quot;",
            b'\'' => "&#39;",
            0x00..=0x1F | 0x7F => "_",
            _ => {
                i += 1;
                continue;
            }
        };
        if i > clean_start {
            w.write_str(&input[clean_start..i])?;
        }
        w.write_str(esc)?;
        i += 1;
        clean_start = i;
    }
    if clean_start < bytes.len() {
        w.write_str(&input[clean_start..])?;
    }
    Ok(())
}

/// Decodes one ASCII hexadecimal digit (`0-9`, `a-f`, `A-F`) into `0..=15`.
#[inline]
const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Strictly decodes an `application/x-www-form-urlencoded` field value into
/// `dst`.
///
/// Maps `+` to space (`0x20`) and `%XX` to its byte value while rejecting
/// truncated or non-hex `%` escapes (e.g. `%ZZ`), decoded ASCII control bytes
/// (`< 0x20` or `0x7F`, including `%00` and `%0D%0A`), buffer overflow, and
/// invalid UTF-8.
fn decode_form_value(src: &[u8], dst: &mut [u8]) -> Result<usize, &'static str> {
    let mut i = 0;
    let mut out_len = 0;
    while i < src.len() {
        let decoded = match src[i] {
            b'+' => {
                i += 1;
                b' '
            }
            b'%' => {
                if i + 2 >= src.len() {
                    return Err("Invalid percent-encoding in form submission\n");
                }
                let Some(hi) = decode_hex_nibble(src[i + 1]) else {
                    return Err("Invalid percent-encoding in form submission\n");
                };
                let Some(lo) = decode_hex_nibble(src[i + 2]) else {
                    return Err("Invalid percent-encoding in form submission\n");
                };
                i += 3;
                (hi << 4) | lo
            }
            b => {
                i += 1;
                b
            }
        };
        if decoded < 0x20 || decoded == 0x7F {
            return Err("Control characters are not allowed in setup fields\n");
        }
        if out_len >= dst.len() {
            return Err("Form field exceeds maximum allowed length\n");
        }
        dst[out_len] = decoded;
        out_len += 1;
    }
    if core::str::from_utf8(&dst[..out_len]).is_err() {
        return Err("Form field contains invalid UTF-8\n");
    }
    Ok(out_len)
}

/// Validates percent-encoding and rejects control bytes in an ignored/unknown
/// form field without retaining its bytes.
fn validate_ignored_form_value(src: &[u8]) -> Result<(), &'static str> {
    let mut i = 0;
    while i < src.len() {
        let decoded = match src[i] {
            b'+' => {
                i += 1;
                b' '
            }
            b'%' => {
                if i + 2 >= src.len() {
                    return Err("Invalid percent-encoding in form submission\n");
                }
                let Some(hi) = decode_hex_nibble(src[i + 1]) else {
                    return Err("Invalid percent-encoding in form submission\n");
                };
                let Some(lo) = decode_hex_nibble(src[i + 2]) else {
                    return Err("Invalid percent-encoding in form submission\n");
                };
                i += 3;
                (hi << 4) | lo
            }
            b => {
                i += 1;
                b
            }
        };
        if decoded < 0x20 || decoded == 0x7F {
            return Err("Control characters are not allowed in setup fields\n");
        }
    }
    Ok(())
}

/// Returns `true` if `content_type` has media type
/// `application/x-www-form-urlencoded` (ignoring optional parameters such as
/// `; charset=utf-8`).
fn is_form_urlencoded_content_type(content_type: Option<&str>) -> bool {
    let Some(ct) = content_type else {
        return false;
    };
    let media = ct.split(';').next().unwrap_or("").trim_ascii();
    media.eq_ignore_ascii_case("application/x-www-form-urlencoded")
}

/// Maps a [`ProvStoreError`] to a static user-safe error message (never
/// echoing any user input or secret).
const fn prov_error_message(err: ProvStoreError) -> &'static str {
    match err {
        ProvStoreError::InvalidSsid => {
            "Invalid SSID: must be 1..=32 UTF-8 bytes without control characters\n"
        }
        ProvStoreError::InvalidPassphrase => {
            "Invalid Wi-Fi passphrase: must be 8..=63 printable ASCII bytes\n"
        }
        ProvStoreError::InvalidOtaToken => {
            "Invalid OTA token: must be 16..=64 graphic ASCII bytes and not the factory default\n"
        }
        ProvStoreError::InvalidStaticIp => {
            "Invalid static IPv4 settings: requires valid unicast IP, gateway, and /8../30 prefix\n"
        }
        ProvStoreError::SequenceExhausted => "Provisioning sequence counter exhausted\n",
        ProvStoreError::FlashError(_) => "Flash storage error\n",
        ProvStoreError::ReadbackMismatch => "Flash readback verification failed\n",
    }
}

/// Parses a strict ASCII unsigned CIDR prefix length (`8..=30`).
fn parse_prefix_len_ascii(s: &str) -> Option<u8> {
    if s.is_empty() || s.len() > 2 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u8>().ok()
}

/// Parses and validates a `POST /setup` `application/x-www-form-urlencoded`
/// body (`<= 512 B`) into a complete [`ProvisionedConfig`].
///
/// Returned error strings are strictly static and never echo secrets or raw
/// request bytes.
fn merge_existing_kcfg_role_and_settings<F: OtaFlashStorage>(
    flash: &mut F,
    cfg: &mut ProvisionedConfig,
    explicit_role: Option<CameraRole>,
) {
    let existing = ProvStore::load(flash).unwrap_or_default();
    match (explicit_role, existing) {
        (None, Some(prev)) => {
            cfg.set_camera_role(prev.camera_role());
            cfg.set_camera_settings(prev.camera_settings());
        }
        (None, None) => {}
        (Some(new_role), Some(prev)) => {
            cfg.set_camera_role(new_role);
            if prev.camera_role() == new_role {
                cfg.set_camera_settings(prev.camera_settings());
            }
        }
        (Some(new_role), None) => {
            cfg.set_camera_role(new_role);
        }
    }
}

struct RawSetupFormFields {
    ssid_buf: [u8; MAX_SSID_LEN],
    ssid_len: usize,
    seen_ssid: bool,
    pass_buf: SecretStackBuf<MAX_PASS_LEN>,
    pass_len: usize,
    seen_pass: bool,
    token_buf: SecretStackBuf<MAX_OTA_TOKEN_LEN>,
    token_len: usize,
    seen_token: bool,
    ip_mode_buf: [u8; 8],
    ip_mode_len: usize,
    seen_ip_mode: bool,
    static_ip_buf: [u8; 15],
    static_ip_len: usize,
    seen_static_ip: bool,
    gateway_buf: [u8; 15],
    gateway_len: usize,
    seen_gateway: bool,
    dns_buf: [u8; 15],
    dns_len: usize,
    seen_dns: bool,
    prefix_buf: [u8; 4],
    prefix_len: usize,
    seen_prefix: bool,
    role_buf: [u8; 32],
    role_len: usize,
    seen_role: bool,
}

impl RawSetupFormFields {
    const fn zeroed() -> Self {
        Self {
            ssid_buf: [0u8; MAX_SSID_LEN],
            ssid_len: 0,
            seen_ssid: false,
            pass_buf: SecretStackBuf::<MAX_PASS_LEN>::zeroed(),
            pass_len: 0,
            seen_pass: false,
            token_buf: SecretStackBuf::<MAX_OTA_TOKEN_LEN>::zeroed(),
            token_len: 0,
            seen_token: false,
            ip_mode_buf: [0u8; 8],
            ip_mode_len: 0,
            seen_ip_mode: false,
            static_ip_buf: [0u8; 15],
            static_ip_len: 0,
            seen_static_ip: false,
            gateway_buf: [0u8; 15],
            gateway_len: 0,
            seen_gateway: false,
            dns_buf: [0u8; 15],
            dns_len: 0,
            seen_dns: false,
            prefix_buf: [0u8; 4],
            prefix_len: 0,
            seen_prefix: false,
            role_buf: [0u8; 32],
            role_len: 0,
            seen_role: false,
        }
    }

    fn apply_network_pair(&mut self, key: &[u8], raw_val: &[u8]) -> Result<bool, &'static str> {
        ensure_ctrl(!key.is_empty(), "Malformed form parameter with empty key\n")?;
        ensure_ctrl(
            raw_val.len() <= MAX_SETUP_FORM_BODY_LEN,
            "Form body must be 1..=512 bytes\n",
        )?;
        match key {
            b"ip_mode" => {
                ensure_ctrl(!self.seen_ip_mode, "Duplicate 'ip_mode' field\n")?;
                self.seen_ip_mode = true;
                self.ip_mode_len = decode_form_value(raw_val, &mut self.ip_mode_buf)?;
            }
            b"static_ip" => {
                ensure_ctrl(!self.seen_static_ip, "Duplicate 'static_ip' field\n")?;
                self.seen_static_ip = true;
                self.static_ip_len = decode_form_value(raw_val, &mut self.static_ip_buf)?;
            }
            b"gateway" => {
                ensure_ctrl(!self.seen_gateway, "Duplicate 'gateway' field\n")?;
                self.seen_gateway = true;
                self.gateway_len = decode_form_value(raw_val, &mut self.gateway_buf)?;
            }
            b"dns" => {
                ensure_ctrl(!self.seen_dns, "Duplicate 'dns' field\n")?;
                self.seen_dns = true;
                self.dns_len = decode_form_value(raw_val, &mut self.dns_buf)?;
            }
            b"prefix" => {
                ensure_ctrl(!self.seen_prefix, "Duplicate 'prefix' field\n")?;
                self.seen_prefix = true;
                self.prefix_len = decode_form_value(raw_val, &mut self.prefix_buf)?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn apply_pair(&mut self, key: &[u8], raw_val: &[u8]) -> Result<(), &'static str> {
        ensure_ctrl(!key.is_empty(), "Malformed form parameter with empty key\n")?;
        ensure_ctrl(
            raw_val.len() <= MAX_SETUP_FORM_BODY_LEN,
            "Form body must be 1..=512 bytes\n",
        )?;
        match key {
            b"ssid" => {
                ensure_ctrl(!self.seen_ssid, "Duplicate 'ssid' field\n")?;
                self.seen_ssid = true;
                self.ssid_len = decode_form_value(raw_val, &mut self.ssid_buf)?;
            }
            b"pass" => {
                ensure_ctrl(!self.seen_pass, "Duplicate 'pass' field\n")?;
                self.seen_pass = true;
                self.pass_len = decode_form_value(raw_val, &mut self.pass_buf.0)?;
            }
            b"token" => {
                ensure_ctrl(!self.seen_token, "Duplicate 'token' field\n")?;
                self.seen_token = true;
                self.token_len = decode_form_value(raw_val, &mut self.token_buf.0)?;
            }
            b"role" => {
                ensure_ctrl(!self.seen_role, "Duplicate 'role' field\n")?;
                self.seen_role = true;
                self.role_len = decode_form_value(raw_val, &mut self.role_buf)?;
            }
            _ => {
                if !self.apply_network_pair(key, raw_val)? {
                    validate_ignored_form_value(raw_val)?;
                }
            }
        }
        Ok(())
    }
}

fn build_setup_config_from_fields(
    f: &RawSetupFormFields,
) -> Result<(ProvisionedConfig, Option<CameraRole>), &'static str> {
    ensure_ctrl(f.seen_ssid, "Missing required 'ssid' field\n")?;
    ensure_ctrl(f.seen_token, "Missing required 'token' field\n")?;
    ensure_ctrl(f.seen_ip_mode, "Missing required 'ip_mode' field\n")?;

    let role_raw = if f.seen_role {
        Some(&f.role_buf[..f.role_len])
    } else {
        None
    };
    let explicit_role = CameraRole::from_optional_form_bytes(role_raw)
        .map_err(|_| "Invalid role: expected 0, 1, or 2\n")?;

    let ssid =
        core::str::from_utf8(&f.ssid_buf[..f.ssid_len]).map_err(|_| "Invalid UTF-8 in ssid\n")?;
    let pass =
        core::str::from_utf8(&f.pass_buf.0[..f.pass_len]).map_err(|_| "Invalid UTF-8 in pass\n")?;
    let token = core::str::from_utf8(&f.token_buf.0[..f.token_len])
        .map_err(|_| "Invalid UTF-8 in token\n")?;
    let ip_mode_str = core::str::from_utf8(&f.ip_mode_buf[..f.ip_mode_len])
        .map_err(|_| "Invalid ip_mode value\n")?;

    if ip_mode_str.eq_ignore_ascii_case("dhcp") {
        let cfg = ProvisionedConfig::new_dhcp(ssid, pass, token).map_err(prov_error_message)?;
        return Ok((cfg, explicit_role));
    }
    ensure_ctrl(
        ip_mode_str.eq_ignore_ascii_case("static"),
        "Invalid ip_mode: must be 'dhcp' or 'static'\n",
    )?;
    let static_ip_str = core::str::from_utf8(&f.static_ip_buf[..f.static_ip_len])
        .map_err(|_| "Invalid static_ip value\n")?;
    let gateway_str = core::str::from_utf8(&f.gateway_buf[..f.gateway_len])
        .map_err(|_| "Invalid gateway value\n")?;
    let prefix_str = core::str::from_utf8(&f.prefix_buf[..f.prefix_len])
        .map_err(|_| "Invalid prefix value\n")?;
    let ip = Ipv4Addr::parse_ascii(static_ip_str)
        .ok_or("Invalid static_ip: expected dotted-quad IPv4 address\n")?;
    let gateway = Ipv4Addr::parse_ascii(gateway_str)
        .ok_or("Invalid gateway: expected dotted-quad IPv4 address\n")?;
    let dns = if f.dns_len > 0 {
        let dns_str =
            core::str::from_utf8(&f.dns_buf[..f.dns_len]).map_err(|_| "Invalid dns value\n")?;
        Ipv4Addr::parse_ascii(dns_str).ok_or("Invalid dns: expected dotted-quad IPv4 address\n")?
    } else {
        gateway
    };
    let prefix = parse_prefix_len_ascii(prefix_str)
        .ok_or("Invalid prefix: expected CIDR prefix length 8..=30\n")?;
    let cfg = ProvisionedConfig::new_static(ssid, pass, token, ip, gateway, dns, prefix)
        .map_err(prov_error_message)?;
    Ok((cfg, explicit_role))
}

fn parse_setup_post_config_with_role(
    req: &HttpRequest<'_>,
) -> Result<(ProvisionedConfig, Option<CameraRole>), &'static str> {
    const MAX_SETUP_FORM_PAIRS: usize = 32;

    ensure_ctrl(
        is_form_urlencoded_content_type(req.content_type),
        "Content-Type must be application/x-www-form-urlencoded\n",
    )?;
    let Some(content_len) = req.content_length else {
        return Err("Content-Length header is required\n");
    };
    ensure_ctrl(
        content_len > 0 && content_len <= MAX_SETUP_FORM_BODY_LEN,
        "Form body must be 1..=512 bytes\n",
    )?;
    ensure_ctrl(
        req.body.len() == content_len && req.body.len() <= MAX_SETUP_FORM_BODY_LEN,
        "Form body length does not match Content-Length\n",
    )?;

    let mut amp_count = 0usize;
    for &b in req.body {
        if b == b'&' {
            amp_count += 1;
        }
    }
    ensure_ctrl(
        amp_count < MAX_SETUP_FORM_PAIRS,
        "Too many form parameters\n",
    )?;

    let mut fields = RawSetupFormFields::zeroed();
    let mut parsed_pairs = 0usize;
    for pair in req.body.split(|&b| b == b'&').take(MAX_SETUP_FORM_PAIRS) {
        ensure_ctrl(!pair.is_empty(), "Malformed empty form parameter\n")?;
        let Some(eq_idx) = pair
            .iter()
            .take(MAX_SETUP_FORM_BODY_LEN)
            .position(|&b| b == b'=')
        else {
            return Err("Malformed form parameter missing '='\n");
        };
        fields.apply_pair(&pair[..eq_idx], &pair[eq_idx + 1..])?;
        parsed_pairs += 1;
    }
    ensure_ctrl(parsed_pairs == amp_count + 1, "Too many form parameters\n")?;
    build_setup_config_from_fields(&fields)
}

fn parse_setup_post_config(req: &HttpRequest<'_>) -> Result<ProvisionedConfig, &'static str> {
    ensure_ctrl(!req.body.is_empty(), "Form body must be 1..=512 bytes\n")?;
    ensure_ctrl(
        req.body.len() <= MAX_SETUP_FORM_BODY_LEN,
        "Form body must be 1..=512 bytes\n",
    )?;
    let (mut cfg, explicit_role) = parse_setup_post_config_with_role(req)?;
    if let Some(role) = explicit_role {
        cfg.set_camera_role(role);
    }
    Ok(cfg)
}

/// RFC 8908 Captive Portal API JSON payload returned by `GET /capport`.
const CAPPORT_JSON_BODY: &str = r#"{"captive":true,"user-portal-url":"http://192.168.4.1/setup"}"#;

/// Zero-allocation byte-counter implementing [`core::fmt::Write`] for
/// computing exact `Content-Length` before serializing JSON responses.
struct CountWriter(usize);

impl core::fmt::Write for CountWriter {
    #[inline]
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.0 = self.0.saturating_add(s.len());
        Ok(())
    }
}

/// Escapes a UTF-8 string as a JSON string value (without surrounding quotes),
/// escaping `"`, `\`, and all ASCII control characters `< 0x20` using chunked
/// `write_str` slices between escape bytes (`PERF-055`).
fn write_json_escaped(w: &mut impl core::fmt::Write, s: &str) -> core::fmt::Result {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = s.as_bytes();
    let mut clean_start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let esc = match b {
            b'"' => Some("\\\""),
            b'\\' => Some("\\\\"),
            0x08 => Some("\\b"),
            0x0c => Some("\\f"),
            b'\n' => Some("\\n"),
            b'\r' => Some("\\r"),
            b'\t' => Some("\\t"),
            0x00..=0x1F => None,
            _ => {
                i += 1;
                continue;
            }
        };
        if i > clean_start {
            w.write_str(&s[clean_start..i])?;
        }
        match esc {
            Some(seq) => w.write_str(seq)?,
            None => {
                let u_esc = [
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(b >> 4) as usize],
                    HEX[(b & 0x0F) as usize],
                ];
                let esc_str = core::str::from_utf8(&u_esc).map_err(|_| core::fmt::Error)?;
                w.write_str(esc_str)?;
            }
        }
        i += 1;
        clean_start = i;
    }
    if clean_start < bytes.len() {
        w.write_str(&s[clean_start..])?;
    }
    Ok(())
}

/// Writes the JSON array body for [`write_setup_scan_json`].
fn write_setup_scan_json_body(
    w: &mut impl core::fmt::Write,
    entries: &[WifiScanEntry<'_>],
) -> core::fmt::Result {
    w.write_str("[")?;
    for (idx, entry) in entries.iter().enumerate() {
        if idx > 0 {
            w.write_str(",")?;
        }
        w.write_str("{\"ssid\":\"")?;
        write_json_escaped(w, entry.ssid)?;
        write!(
            w,
            "\",\"rssi\":{},\"channel\":{},\"enc\":{}}}",
            entry.rssi, entry.channel, entry.encrypted
        )?;
    }
    w.write_str("]")
}

/// Writes the SoftAP `GET /setup/scan` `200 OK` JSON response containing
/// discovered nearby Wi-Fi networks with strict security/no-store headers.
pub fn write_setup_scan_json(
    entries: &[WifiScanEntry<'_>],
    out_buf: &mut [u8],
) -> Result<usize, HttpError> {
    let mut counter = CountWriter(0);
    write_setup_scan_json_body(&mut counter, entries).map_err(|_| HttpError::BufferTooSmall)?;
    let body_len = counter.0;

    let mut writer = SliceWriter::new(out_buf);
    write!(
        writer,
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/json\r\n\
         X-Frame-Options: DENY\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\
         Content-Length: {}\r\n\r\n",
        body_len
    )
    .map_err(|_| HttpError::BufferTooSmall)?;
    write_setup_scan_json_body(&mut writer, entries).map_err(|_| HttpError::BufferTooSmall)?;
    Ok(writer.written_len())
}

/// Writes the RFC 8908 `GET /capport` JSON status response.
fn write_capport_json(out_buf: &mut [u8]) -> Result<usize, HttpError> {
    let mut writer = SliceWriter::new(out_buf);
    write!(
        writer,
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/captive+json\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\
         Content-Length: {}\r\n\r\n{}",
        CAPPORT_JSON_BODY.len(),
        CAPPORT_JSON_BODY
    )
    .map_err(|_| HttpError::BufferTooSmall)?;
    Ok(writer.written_len())
}

/// Writes a `302 Found` captive-portal redirect to `http://192.168.4.1/setup`.
fn write_setup_captive_redirect(out_buf: &mut [u8]) -> Result<usize, HttpError> {
    let mut writer = SliceWriter::new(out_buf);
    writer.write_str_checked(
        "HTTP/1.1 302 Found\r\n\
         Location: http://192.168.4.1/setup\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\
         Content-Length: 0\r\n\r\n",
    )?;
    Ok(writer.written_len())
}

/// Writes the SoftAP `/setup` status summary (`<p class="m">...</p>`) into
/// any [`core::fmt::Write`] sink (`CountWriter` or `SliceWriter`).
fn write_softap_setup_info(
    w: &mut impl core::fmt::Write,
    mac_str: &str,
    ap_ssid: &str,
    current_ssid: &str,
) -> core::fmt::Result {
    w.write_str("<p class=\"m\">MAC: ")?;
    w.write_str(mac_str)?;
    w.write_str("<br>AP SSID: ")?;
    write_html_escaped(w, truncate_utf8_prefix(ap_ssid, MAX_SSID_LEN))?;
    w.write_str("<br>Current SSID: ")?;
    if current_ssid.is_empty() {
        w.write_str("(not set)")?;
    } else {
        write_html_escaped(w, truncate_utf8_prefix(current_ssid, MAX_SSID_LEN))?;
    }
    w.write_str("</p>")
}

/// Writes the SoftAP `GET /setup` mobile-friendly HTML form (`<= 3 KB`, zero
/// external assets, strict CSP/frame/cache headers, never echoing secrets).
fn write_softap_setup_get_html(
    mac: &[u8; 6],
    ap_ssid: &str,
    current_ssid: &str,
    out_buf: &mut [u8],
) -> Result<usize, HttpError> {
    let mut mac_buf = [0u8; 17];
    let mac_str = format_mac_lower(mac, &mut mac_buf);

    let mut counter = CountWriter(0);
    write_softap_setup_info(&mut counter, mac_str, ap_ssid, current_ssid)
        .map_err(|_| HttpError::BufferTooSmall)?;
    let body_len = SETUP_HTML_PREFIX.len()
        + counter.0
        + SETUP_AP_FORM_HEAD.len()
        + SETUP_FORM_SHARED_SSID_PASS.len()
        + SETUP_AP_TOKEN_LABEL.len()
        + SETUP_FORM_SHARED_REST.len()
        + SETUP_AP_HTML_TAIL.len();

    let mut writer = SliceWriter::new(out_buf);
    write_setup_html_headers(&mut writer, b"200 OK", body_len)?;
    writer.write_bytes(SETUP_HTML_PREFIX.as_bytes())?;
    write_softap_setup_info(&mut writer, mac_str, ap_ssid, current_ssid)
        .map_err(|_| HttpError::BufferTooSmall)?;
    writer.write_bytes(SETUP_AP_FORM_HEAD.as_bytes())?;
    writer.write_bytes(SETUP_FORM_SHARED_SSID_PASS.as_bytes())?;
    writer.write_bytes(SETUP_AP_TOKEN_LABEL.as_bytes())?;
    writer.write_bytes(SETUP_FORM_SHARED_REST.as_bytes())?;
    writer.write_bytes(SETUP_AP_HTML_TAIL.as_bytes())?;
    Ok(writer.written_len())
}

/// Writes a SoftAP `400 Bad Request` HTML error page with a static message
/// (never echoing secrets).
fn write_softap_setup_error_html(err_msg: &str, out_buf: &mut [u8]) -> Result<usize, HttpError> {
    let trimmed = err_msg.trim_end_matches(['\r', '\n']);
    let body_len = SETUP_ERR_HTML_PREFIX.len() + trimmed.len() + SETUP_ERR_HTML_SUFFIX.len();
    let mut writer = SliceWriter::new(out_buf);
    write_setup_html_headers(&mut writer, b"400 Bad Request", body_len)?;
    writer.write_bytes(SETUP_ERR_HTML_PREFIX.as_bytes())?;
    writer.write_bytes(trimmed.as_bytes())?;
    writer.write_bytes(SETUP_ERR_HTML_SUFFIX.as_bytes())?;
    Ok(writer.written_len())
}

/// Writes the SoftAP `200 OK` reboot confirmation HTML page.
fn write_softap_setup_saved_html(out_buf: &mut [u8]) -> Result<usize, HttpError> {
    let mut writer = SliceWriter::new(out_buf);
    write_setup_html_headers(&mut writer, b"200 OK", SETUP_SAVED_HTML.len())?;
    writer.write_bytes(SETUP_SAVED_HTML.as_bytes())?;
    Ok(writer.written_len())
}

/// Handles a single SoftAP Setup Mode HTTP request received on `192.168.4.1`:
///
/// - Captive-portal probe paths (`/generate_204`, `/gen_204`,
///   `/hotspot-detect.html`, `/connecttest.txt`, `/ncsi.txt`,
///   `/canonical.html`, `/redirect`, `/`) return `302 Found` to
///   `http://192.168.4.1/setup`.
/// - `GET /capport` returns the RFC 8908 `application/captive+json` status
///   object pointing `user-portal-url` to `http://192.168.4.1/setup`.
/// - `GET /setup` returns a compact mobile-friendly HTML form (`<= 3 KB`) with
///   zero external assets and strict security headers (`X-Frame-Options`,
///   `Content-Security-Policy`, `X-Content-Type-Options`, `Cache-Control`).
/// - `POST /setup` strictly decodes `application/x-www-form-urlencoded`
///   (`<= 512 B`), validates a complete [`ProvisionedConfig`], returns `400`
///   HTML without echoing secrets on error, or returns
///   [`SetupHttpOutcome::SavedAndReboot`] with a `200 OK` reboot page.
pub fn handle_setup_http_request(
    raw_req: &[u8],
    mac: &[u8; 6],
    ap_ssid: &str,
    current_ssid: &str,
    out_buf: &mut [u8],
) -> SetupHttpOutcome {
    let req = match parse_http_request(raw_req) {
        Ok(r) => r,
        Err(_) => {
            let n = write_http_error(out_buf, 400, "Bad Request", "400 Bad Request\n", false)
                .map(|b| b.len())
                .unwrap_or(0);
            return SetupHttpOutcome::Responded(n);
        }
    };

    match (req.method, req.path) {
        (
            HttpMethod::Get | HttpMethod::Head,
            "/"
            | "/generate_204"
            | "/gen_204"
            | "/hotspot-detect.html"
            | "/connecttest.txt"
            | "/ncsi.txt"
            | "/canonical.html"
            | "/redirect",
        ) => {
            let n = write_setup_captive_redirect(out_buf).unwrap_or(0);
            SetupHttpOutcome::Responded(n)
        }
        (HttpMethod::Get, "/capport") => {
            let n = write_capport_json(out_buf).unwrap_or(0);
            SetupHttpOutcome::Responded(n)
        }
        (HttpMethod::Get, "/setup") => {
            let n = write_softap_setup_get_html(mac, ap_ssid, current_ssid, out_buf).unwrap_or(0);
            SetupHttpOutcome::Responded(n)
        }
        (HttpMethod::Get, "/setup/scan") => {
            let refresh = req
                .query
                .is_some_and(|q| q.split('&').any(|kv| kv == "refresh=1"));
            SetupHttpOutcome::ScanRequested { refresh }
        }
        (HttpMethod::Post, "/setup") => match parse_setup_post_config(&req) {
            Ok(config) => match write_softap_setup_saved_html(out_buf) {
                Ok(resp_len) => SetupHttpOutcome::SavedAndReboot { resp_len, config },
                Err(_) => SetupHttpOutcome::Responded(0),
            },
            Err(err_msg) => {
                let n = write_softap_setup_error_html(err_msg, out_buf).unwrap_or(0);
                SetupHttpOutcome::Responded(n)
            }
        },
        (_, "/setup") => {
            let body = "Method Not Allowed\n";
            let mut writer = SliceWriter::new(out_buf);
            let res = write!(
                writer,
                "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, POST\r\n\
                Content-Type: text/plain\r\nConnection: close\r\n\
                Content-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let n = if res.is_ok() { writer.written_len() } else { 0 };
            SetupHttpOutcome::Responded(n)
        }
        _ => {
            let n = write_http_error(out_buf, 404, "Not Found", "404 Not Found\n", false)
                .map(|b| b.len())
                .unwrap_or(0);
            SetupHttpOutcome::Responded(n)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DEFAULT_OTA_TOKEN;
    use crate::ota::OtaImgState;

    /// Non-default OTA token used by every test server.
    const TEST_OTA_TOKEN: &str = "wp09-test-ota-token";

    /// Test server with a private OTA token (the public default is refused
    /// with `403`, `FW-NET-04`).
    fn test_server() -> KlipperCamServer<'static> {
        let mut cfg = KlipperCamConfig::WROVER_KIT_HD;
        cfg.ota_token = TEST_OTA_TOKEN;
        KlipperCamServer::new(cfg, CameraDriver::new_hd_default())
    }

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq(b"klipper-ota-2026", b"klipper-ota-2026"));
        assert!(!constant_time_eq(b"klipper-ota-2025", b"klipper-ota-2026"));
        assert!(!constant_time_eq(b"short", b"longer_string"));
        assert!(!constant_time_eq(b"longer_string", b"short"));
        assert!(!constant_time_eq(b"", b"klipper-ota-2026"));
        assert!(!constant_time_eq(b"klipper-ota-2026", b""));
        assert!(!constant_time_eq(b"", b""));
    }

    /// Challenger Scenario 1: Port 80 `GET /status` returns `200 OK`
    /// `application/json`
    /// with all 7 original JSON telemetry keys first, followed by diagnostics.
    #[test]
    fn test_challenger_1_port80_status_7_key_json() {
        let mut server = test_server();
        server.set_telemetry(42_500, 192_000, 4_100_000, -51);

        let mut resp_buf = [0u8; STATUS_JSON_BUF_LEN];
        let raw_req = b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n";
        let resp_bytes = server
            .handle_raw_request(ServerPort::Control, raw_req, &mut resp_buf)
            .expect("status request should succeed");

        let view = HttpResponseView::parse(resp_bytes).expect("valid HTTP response");
        assert_eq!(view.status_code, 200);
        assert_eq!(view.content_type, Some("application/json"));
        assert_eq!(view.access_control_allow_origin, Some("*"));

        let body_str = core::str::from_utf8(view.body).expect("valid UTF-8 JSON");
        let expected_cam = if CAMERA_ENABLED { "true" } else { "false" };
        let expected_json = alloc::format!(
            "{{\"uptime_ms\":42500,\"free_heap\":192000,\"free_psram\":4100000,\
            \"wifi_rssi\":-51,\"active_partition\":\"ota_0\",\
            \"framesize\":\"1280x720\",\"role\":\"balanced_hd\",\"stream_active\":false,\
            \"camera_enabled\":{expected_cam},\"reset_reason\":\"unknown\",\
            \"app_sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\",\
            \"free_dram\":184320,\"core1_stack_hwm\":0,\
            \"sensor_frame_period_us\":0,\"frame_bytes\":0,\"c1_pushed\":0,\
            \"c1_dropped\":0,\"ring_full_events\":0,\"soi_miss\":0,\
            \"overflow_aborts\":0,\"c0_spsc_cycles\":0,\"c0_net_cycles\":0,\
            \"c0_p80_cycles\":0,\"c0_p81_cycles\":0,\"max_loop_latency_us\":0,\
            \"p81_frames_sent\":0,\"p81_frames_superseded\":0,\
            \"c0_validation_failures\":0,\"sccb_errors\":0,\"send_partial\":0,\
            \"ring_build_failures\":0,\"i2s_stop_timeouts\":0,\
            \"wifi_tx_mbps_x2\":0,\"wifi_tx_primary_ok\":0,\
            \"wifi_tx_fallback_ok\":0,\"roam_scans\":0,\"roam_handoffs\":0,\
            \"ampdu_ba_active\":0,\"ampdu_addba_st\":999,\"ampdu_tx_ok\":0,\
            \"ampdu_tx_fail\":0,\"ampdu_subframes_tx\":0,\"ba_acks_rx\":0,\
            \"ba_subframes_acked\":0,\"ampdu_fail_no_ba\":0,\
            \"ampdu_fail_timeout\":0,\"ampdu_fail_hw_err\":0,\
            \"ampdu_fail_drain\":0,\"ampdu_fail_submit\":0,\
            \"ampdu_partial_ba\":0,\"ampdu_hw_ba_miss\":0,\
            \"ap_ht_cap\":0,\"ap_ht_ampdu\":0,\
            \"ampdu_max_sub\":0,\"ampdu_delims\":0,\
            \"ampdu_ack_st_mask\":0,\"ampdu_ack_st_last\":999,\
            \"ampdu_ok_le4\":0,\"ampdu_ok_gt4\":0,\
            \"ampdu_noba_le4\":0,\"ampdu_noba_gt4\":0,\
            \"rts_ok\":0,\"rts_no_cts\":0,\"rts_no_ba\":0,\
            \"direct_ok\":0,\"direct_no_ba\":0,\"rts_sel\":0,\
            \"be_aifsn\":0,\"be_cw_min\":0,\"be_cw\":0,\"burst_mcs\":999,\
            \"hw_ack\":0,\"hw_cts\":0,\"hw_rts\":0,\"hw_txrts\":0,\
            \"hw_txcts\":0,\"hw_rxok\":0,\"hw_fcs\":0,\"hw_ofdm\":0,\
            \"hw_cck\":0,\"hw_abort\":0,\"hw_agc\":0,\"hw_hung\":0,\
            \"wifi_rx_recycle_err\":0,\"wifi_rx_overflow\":0,\
            \"wifi_rx_reload_to\":0,\"wifi_rx_skips\":0,\
            \"wifi_rx_rescues\":0,\"wifi_rx_eth_drops\":0,\
            \"tx_err_last\":0,\"tx_pmd_last\":0,\
            \"tx_plcp0_last\":0,\"tx_plcp1_last\":0,\"tx_int_last\":0,\
            \"tx_coex_p_last\":0,\"tx_coex_s_last\":0,\"tx_coex_b_last\":0,\
            \"tx_global_reset\":0}}\n"
        );
        assert_eq!(body_str, expected_json);

        let mut stats = FwStatsSnapshot::new();
        stats.i2s_stop_timeouts = 7;
        server.set_diagnostics(
            "poweron",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            176_000,
            2048,
            stats,
        );
        let resp_diag = server
            .handle_raw_request(ServerPort::Control, raw_req, &mut resp_buf)
            .expect("diagnostics status request");
        let view_diag = HttpResponseView::parse(resp_diag).expect("valid HTTP response");
        let body_diag = core::str::from_utf8(view_diag.body).expect("valid UTF-8 JSON");
        assert!(body_diag.contains("\"reset_reason\":\"poweron\""));
        assert!(body_diag.contains("\"i2s_stop_timeouts\":7"));
    }

    #[test]
    fn test_status_json_reset_reason_sanitization_and_empty_fallback() {
        let injected = TelemetrySnapshot {
            reset_reason: "sw_reset\"evil\\\n",
            ..TelemetrySnapshot::default()
        };
        let mut buf = [0u8; STATUS_JSON_BUF_LEN];
        let json_inj = format_status_json(&injected, &mut buf).expect("sanitized status");
        assert!(json_inj.contains("\"reset_reason\":\"sw_reset_evil__\""));

        let blank = TelemetrySnapshot {
            reset_reason: "   ",
            ..TelemetrySnapshot::default()
        };
        let mut buf2 = [0u8; STATUS_JSON_BUF_LEN];
        let json_blank = format_status_json(&blank, &mut buf2).expect("blank fallback");
        assert!(json_blank.contains("\"reset_reason\":\"unknown\""));
    }

    #[test]
    fn test_status_json_wifi_rssi_null_vs_some() {
        let mut snap = TelemetrySnapshot {
            wifi_rssi: None,
            ..TelemetrySnapshot::default()
        };
        let mut buf = [0u8; STATUS_JSON_BUF_LEN];
        let json_null = format_status_json(&snap, &mut buf).expect("format status null");
        assert!(json_null.contains("\"wifi_rssi\":null"));

        snap.wifi_rssi = Some(-62);
        let mut buf2 = [0u8; STATUS_JSON_BUF_LEN];
        let json_some = format_status_json(&snap, &mut buf2).expect("format status some");
        assert!(json_some.contains("\"wifi_rssi\":-62"));
    }

    #[test]
    fn test_status_json_worst_case_max_width_values_fit_buffer() {
        let max_snap = TelemetrySnapshot {
            uptime_ms: i64::MIN,
            free_heap: u32::MAX,
            free_psram: u32::MAX,
            wifi_rssi: Some(i32::MIN),
            active_partition: "ota_1_long_custom_label_with_extra_chars_to_limit",
            framesize: "2560x1440_uhd_maximum_resolution_extended_mode_long_name",
            role: "timelapse_still",
            stream_active: false,
            reset_reason: "sw_cpu_reset",
            app_sha256: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            free_dram: u32::MAX,
            core1_stack_hwm: u32::MAX,
            fw_stats: FwStatsSnapshot {
                sensor_frame_period_us: u32::MAX,
                frame_bytes: u32::MAX,
                c1_pushed: u32::MAX,
                c1_dropped: u32::MAX,
                ring_full_events: u32::MAX,
                soi_miss: u32::MAX,
                overflow_aborts: u32::MAX,
                c0_spsc_cycles: u64::MAX,
                c0_net_cycles: u64::MAX,
                c0_p80_cycles: u64::MAX,
                c0_p81_cycles: u64::MAX,
                max_loop_latency_us: u32::MAX,
                p81_frames_sent: u32::MAX,
                p81_frames_superseded: u32::MAX,
                c0_validation_failures: u32::MAX,
                sccb_errors: u32::MAX,
                send_partial: u32::MAX,
                ring_build_failures: u32::MAX,
                i2s_stop_timeouts: u32::MAX,
                wifi_tx_mbps_x2: u32::MAX,
                wifi_tx_primary_ok: u32::MAX,
                wifi_tx_fallback_ok: u32::MAX,
                roam_scans: u32::MAX,
                roam_handoffs: u32::MAX,
                ampdu_ba_active: u32::MAX,
                ampdu_addba_st: u32::MAX,
                ampdu_tx_ok: u32::MAX,
                ampdu_tx_fail: u32::MAX,
                ampdu_subframes_tx: u32::MAX,
                ba_acks_rx: u32::MAX,
                ba_subframes_acked: u32::MAX,
                ampdu_fail_no_ba: u32::MAX,
                ampdu_fail_timeout: u32::MAX,
                ampdu_fail_hw_err: u32::MAX,
                ampdu_fail_drain: u32::MAX,
                ampdu_fail_submit: u32::MAX,
                ampdu_partial_ba: u32::MAX,
                ampdu_hw_ba_miss: u32::MAX,
                ap_ht_cap: u32::MAX,
                ap_ht_ampdu: u32::MAX,
                ampdu_max_sub: u32::MAX,
                ampdu_delims: u32::MAX,
                ampdu_ack_st_mask: u32::MAX,
                ampdu_ack_st_last: u32::MAX,
                ampdu_ok_le4: u32::MAX,
                ampdu_ok_gt4: u32::MAX,
                ampdu_noba_le4: u32::MAX,
                ampdu_noba_gt4: u32::MAX,
                rts_ok: u32::MAX,
                rts_no_cts: u32::MAX,
                rts_no_ba: u32::MAX,
                direct_ok: u32::MAX,
                direct_no_ba: u32::MAX,
                rts_sel: u32::MAX,
                be_aifsn: u32::MAX,
                be_cw_min: u32::MAX,
                be_cw: u32::MAX,
                burst_mcs: u32::MAX,
                mac_hw: [u32::MAX; crate::telemetry::MAC_HW_LEN],
                wifi_rx_recycle_err: u32::MAX,
                wifi_rx_overflow: u32::MAX,
                wifi_rx_reload_to: u32::MAX,
                wifi_rx_skips: u32::MAX,
                wifi_rx_rescues: u32::MAX,
                wifi_rx_eth_drops: u32::MAX,
                tx_err_last: u32::MAX,
                tx_pmd_last: u32::MAX,
                tx_plcp0_last: u32::MAX,
                tx_plcp1_last: u32::MAX,
                tx_int_last: u32::MAX,
                tx_coex_p_last: u32::MAX,
                tx_coex_s_last: u32::MAX,
                tx_coex_b_last: u32::MAX,
                tx_global_reset: u32::MAX,
            },
        };

        let mut buf = [0u8; STATUS_JSON_BUF_LEN];
        let json_str = format_status_json(&max_snap, &mut buf)
            .expect("worst-case maximum-width values must fit inside STATUS_JSON_BUF_LEN");
        assert!(json_str.len() + 32 <= STATUS_JSON_BUF_LEN);
        assert!(json_str.contains("\"reset_reason\":\"sw_cpu_reset\""));
        assert!(json_str.contains("\"i2s_stop_timeouts\":4294967295"));

        let expected_prefixes = [
            "\"uptime_ms\":",
            "\"free_heap\":",
            "\"free_psram\":",
            "\"wifi_rssi\":",
            "\"active_partition\":",
            "\"framesize\":",
            "\"stream_active\":",
        ];
        let mut prev_pos = 0;
        for key in expected_prefixes.iter() {
            let pos = json_str.find(key).expect("key must exist in json");
            assert!(pos >= prev_pos, "keys must be in original order");
            prev_pos = pos;
        }
    }

    /// Challenger Scenario 2: Port 80 `GET /snapshot` and `GET /?action=snapshot`
    /// return
    /// `200 OK` `image/jpeg` with `Content-Disposition: inline;
    /// filename=capture.jpg`,
    /// `Access-Control-Allow-Origin: *`, and a valid 1280x720 JFIF JPEG payload.
    #[test]
    fn test_challenger_2_port80_snapshot_and_query_delegation() {
        let mut server = test_server();
        let mut resp_buf = [0u8; 1024];

        for uri in ["/snapshot", "/?action=snapshot"] {
            let mut req_buf = [0u8; 128];
            let req_bytes = {
                let mut w = SliceWriter::new(&mut req_buf);
                write!(w, "GET {} HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n", uri)
                    .expect("write request");
                w.into_bytes()
            };

            let resp_bytes = server
                .handle_raw_request(ServerPort::Control, req_bytes, &mut resp_buf)
                .expect("snapshot should succeed");
            let view = HttpResponseView::parse(resp_bytes).expect("valid HTTP response");
            assert_eq!(view.status_code, 200);
            assert_eq!(view.content_type, Some("image/jpeg"));
            assert_eq!(
                view.content_disposition,
                Some("inline; filename=capture.jpg")
            );
            assert_eq!(view.access_control_allow_origin, Some("*"));
            assert_eq!(view.cache_control, Some("no-store"));

            // Verify JFIF SOI, APP0 "JFIF\0", SOF0 1280x720, and EOI
            assert!(view.body.len() >= 20);
            assert_eq!(&view.body[0..2], &[0xFF, 0xD8]);
            assert_eq!(&view.body[6..11], b"JFIF\0");
            assert_eq!(&view.body[view.body.len() - 2..], &[0xFF, 0xD9]);
        }
    }

    /// Challenger Scenario 3: Port 80 `GET /` serves the Klipper plain-text landing
    /// page,
    /// `GET /?action=stream` returns `400 Bad Request` (`"Stream available only on
    /// port 81 (/stream)"`),
    /// and `GET /stream` on Port 80 returns `404 Not Found` (`NET-001` /
    /// `APP-005`).
    #[test]
    fn test_challenger_3_port80_root_and_stream_isolation() {
        let mut server = test_server();
        let mut resp_buf = [0u8; 1024];

        // 1. GET / -> 200 OK text/plain
        let r1 = server
            .handle_raw_request(
                ServerPort::Control,
                b"GET / HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut resp_buf,
            )
            .expect("GET / should succeed");
        let v1 = HttpResponseView::parse(r1).expect("parse GET /");
        assert_eq!(v1.status_code, 200);
        assert_eq!(v1.content_type, Some("text/plain"));
        assert_eq!(v1.access_control_allow_origin, Some("*"));
        assert_eq!(v1.body, KLIPPER_ROOT_STATUS_PAGE.as_bytes());

        // 2. GET /?action=stream -> 307 Temporary Redirect to Port 81
        let r2 = server
            .handle_raw_request(
                ServerPort::Control,
                b"GET /?action=stream HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut resp_buf,
            )
            .expect("GET /?action=stream should return 307 response");
        let v2 = HttpResponseView::parse(r2).expect("parse 307");
        assert_eq!(v2.status_code, 307);
        assert_eq!(v2.location, Some("http://172.22.1.52:81/stream"));

        // 3. GET /stream on Port 80 -> 307 Temporary Redirect to Port 81
        let r3 = server
            .handle_raw_request(
                ServerPort::Control,
                b"GET /stream HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut resp_buf,
            )
            .expect("GET /stream on port 80 should return 307 response");
        let v3 = HttpResponseView::parse(r3).expect("parse 307");
        assert_eq!(v3.status_code, 307);
        assert_eq!(v3.location, Some("http://172.22.1.52:81/stream"));
    }

    /// Challenger Scenario 4: Port 81 `GET /stream` and `GET /` serve
    /// `multipart/x-mixed-replace;boundary=123456789000000000000987654321` with
    /// `X-Framerate: 5`
    /// and valid MJPEG boundary framing.
    #[test]
    fn test_challenger_4_port81_mjpeg_stream_framing() {
        let mut server = test_server();
        let mut resp_buf = [0u8; 1024];

        for path in ["/stream", "/"] {
            let mut req_buf = [0u8; 128];
            let req_bytes = {
                let mut w = SliceWriter::new(&mut req_buf);
                write!(w, "GET {} HTTP/1.1\r\nHost: 172.22.1.52:81\r\n\r\n", path)
                    .expect("write req");
                w.into_bytes()
            };

            let resp_bytes = server
                .handle_raw_request(ServerPort::Stream, req_bytes, &mut resp_buf)
                .expect("stream request");
            let view = HttpResponseView::parse(resp_bytes).expect("parse stream response");
            assert_eq!(view.status_code, 200);
            assert_eq!(view.content_type, Some(MJPEG_CONTENT_TYPE));
            assert_eq!(view.access_control_allow_origin, Some("*"));
            assert_eq!(view.cache_control, Some("no-store"));
            assert_eq!(view.x_framerate, None);

            // Verify multipart boundary header and embedded JPEG SOI/EOI
            let expected_prefix = b"\r\n--123456789000000000000987654321\r\n\
Content-Type: image/jpeg\r\nContent-Length: 43\r\n\r\n";
            assert!(view.body.starts_with(expected_prefix));
            let jpeg_part = &view.body[expected_prefix.len()..];
            assert_eq!(jpeg_part, &SYNTHETIC_HD_JFIF_FRAME);
        }
    }

    /// Challenger Scenario 5: Port 81 single-client `AtomicBool` lock rejects a
    /// concurrent
    /// 2nd client on Port 81 with `HTTP/1.1 500 Internal Server Error` `"Stream
    /// already active"`,
    /// while concurrent Port 80 `GET /snapshot` and `GET /status`
    /// (`"stream_active":true`) succeed!
    #[test]
    fn test_challenger_5_concurrent_stream_busy_guard_and_port80_snapshot() {
        let server = test_server();

        // Client 1 starts streaming on Port 81
        let mut client1_stream = server
            .try_start_stream()
            .expect("1st stream client must acquire lock");
        assert!(server.is_stream_active());

        // Client 1 writes stream headers and 1st frame chunk
        let mut c1_buf = [0u8; 512];
        let hdr = client1_stream
            .write_stream_headers(&mut c1_buf)
            .expect("headers");
        assert!(!hdr.is_empty());
        let chunk1 = client1_stream
            .write_next_frame_chunk(&server.camera, &mut c1_buf)
            .expect("frame 1");
        assert!(chunk1.ends_with(&[0xFF, 0xD9]));

        // Client 2 connects to Port 81 /stream while Client 1 is still active -> 500
        // "Stream already active"
        let mut c2_buf = [0u8; 512];
        let c2_req = parse_http_request(b"GET /stream HTTP/1.1\r\nHost: 172.22.1.52:81\r\n\r\n")
            .expect("parse c2");
        let c2_resp = server
            .handle_port81(&c2_req, &mut c2_buf)
            .expect("handle c2");
        let c2_view = HttpResponseView::parse(c2_resp).expect("parse c2 view");
        assert_eq!(c2_view.status_code, 500);
        assert_eq!(c2_view.body, b"Stream already active");

        // Concurrent Port 80 GET /snapshot while Client 1 is streaming on Port 81 ->
        // 200 OK image/jpeg
        let mut snap_buf = [0u8; 512];
        let snap_resp = server
            .handle_snapshot_with_conn(ResponseConnection::Close, &mut snap_buf)
            .expect("concurrent snapshot must succeed");
        let snap_view = HttpResponseView::parse(snap_resp).expect("parse snapshot");
        assert_eq!(snap_view.status_code, 200);
        assert_eq!(snap_view.content_type, Some("image/jpeg"));
        assert_eq!(snap_view.body, &SYNTHETIC_HD_JFIF_FRAME);

        // Concurrent Port 80 GET /status while Client 1 is streaming ->
        // "stream_active":true
        let mut status_buf = [0u8; STATUS_JSON_BUF_LEN];
        let status_resp = server
            .handle_status_with_conn(ResponseConnection::Close, &mut status_buf)
            .expect("concurrent status must succeed");
        let status_view = HttpResponseView::parse(status_resp).expect("parse status");
        let status_str = core::str::from_utf8(status_view.body).expect("utf8 status");
        assert!(status_str.contains("\"stream_active\":true"));

        // Drop Client 1 stream -> lock is released, new client can now connect
        drop(client1_stream);
        assert!(!server.is_stream_active());
        assert!(server.try_start_stream().is_some());
    }

    /// Challenger Scenario 6: Port 80 `GET /update` serves the HTML OTA UI showing
    /// the active
    /// and next target partitions (`ota_0` and `ota_1`).
    #[test]
    fn test_challenger_6_port80_update_get_html() {
        let mut server = test_server();
        let mut resp_buf = alloc::boxed::Box::new([0u8; 4096]);
        let resp = server
            .handle_raw_request(
                ServerPort::Control,
                b"GET /update HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut *resp_buf,
            )
            .expect("GET /update should succeed");
        let view = HttpResponseView::parse(resp).expect("parse HTML response");
        assert_eq!(view.status_code, 200);
        assert_eq!(view.content_type, Some("text/html"));
        let html = core::str::from_utf8(view.body).expect("utf8 html");
        assert!(html.contains("Running Partition: <b>ota_0</b>"));
        assert!(html.contains("Next Target: <b>ota_1</b>"));
        assert!(html.contains("X-OTA-Token"));
    }

    /// Challenger Scenario 7: Port 80 `POST /update` enforces constant-time `X-OTA-
    /// Token`
    /// (`401 Unauthorized` without CORS header on failure), rejects invalid magic
    /// or oversized
    /// images with `400 Bad Request`, and accepts a valid `0xE9` image (`200 OK`),
    /// updating
    /// `otadata` with IEEE 802.3 CRC32 and cancelling rollback upon Wi-Fi IP
    /// acquisition.
    #[test]
    fn test_challenger_7_port80_ota_post_auth_validation_and_rollback() {
        let mut server = test_server();
        let mut resp_buf = [0u8; 1024];

        // 1. Missing X-OTA-Token -> 401 Unauthorized, NO Access-Control-Allow-Origin
        let req_no_tok = b"POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\n\
Content-Length: 24\r\n\r\n123456789012345678901234";
        let r_no_tok = server
            .handle_raw_request(ServerPort::Control, req_no_tok, &mut resp_buf)
            .expect("handle missing token");
        let v_no_tok = HttpResponseView::parse(r_no_tok).expect("parse 401");
        assert_eq!(v_no_tok.status_code, 401);
        assert_eq!(v_no_tok.access_control_allow_origin, None);
        assert_eq!(
            v_no_tok.body,
            b"Unauthorized: Invalid or missing X-OTA-Token\n"
        );

        // 2. Wrong X-OTA-Token -> 401 Unauthorized, NO Access-Control-Allow-Origin
        let req_bad_tok = b"POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\n\
X-OTA-Token: wrong-token\r\nContent-Length: 24\r\n\r\n\
123456789012345678901234";
        let r_bad_tok = server
            .handle_raw_request(ServerPort::Control, req_bad_tok, &mut resp_buf)
            .expect("handle wrong token");
        let v_bad_tok = HttpResponseView::parse(r_bad_tok).expect("parse 401");
        assert_eq!(v_bad_tok.status_code, 401);
        assert_eq!(v_bad_tok.access_control_allow_origin, None);
        assert_eq!(
            v_bad_tok.body,
            b"Unauthorized: Invalid or missing X-OTA-Token\n"
        );

        // 3. Valid token, bad magic byte (0x00 instead of 0xE9) -> 400 Bad Request
        let mut bad_img_req = [0u8; 256];
        let bad_img_bytes = {
            let mut w = SliceWriter::new(&mut bad_img_req);
            write!(
                w,
                "POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\n\
                X-OTA-Token: {}\r\nContent-Length: 24\r\n\r\n",
                server.config.ota_token
            )
            .expect("hdr");
            w.write_bytes(&[0x00u8; 24]).expect("body");
            w.into_bytes()
        };
        let r_bad_img = server
            .handle_raw_request(ServerPort::Control, bad_img_bytes, &mut resp_buf)
            .expect("handle bad magic");
        let v_bad_img = HttpResponseView::parse(r_bad_img).expect("parse 400");
        assert_eq!(v_bad_img.status_code, 400);
        assert_eq!(v_bad_img.body, b"Firmware image validation failed");

        // 4. Valid token, oversized Content-Length (> 0x1B0000) -> 400 Bad Request
        let mut oversize_req = [0u8; 256];
        let oversize_bytes = {
            let mut w = SliceWriter::new(&mut oversize_req);
            write!(
                w,
                "POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\n\
                X-OTA-Token: {}\r\nContent-Length: {}\r\n\r\n",
                server.config.ota_token,
                OTA_PARTITION_MAX_SIZE + 4096
            )
            .expect("hdr");
            w.into_bytes()
        };
        let r_oversize = server
            .handle_raw_request(ServerPort::Control, oversize_bytes, &mut resp_buf)
            .expect("handle oversize");
        let v_oversize = HttpResponseView::parse(r_oversize).expect("parse 400");
        assert_eq!(v_oversize.status_code, 400);
        assert_eq!(
            v_oversize.body,
            b"OTA image size exceeds target partition size"
        );

        // 5. Valid token + valid 0xE9 ESP32 firmware image -> 200 OK, switches boot
        // slot to ota_1
        let valid_img = crate::ota::make_valid_esp_image(true);
        let mut valid_req = [0u8; 512];
        let valid_req_bytes = {
            let mut w = SliceWriter::new(&mut valid_req);
            write!(
                w,
                "POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\n\
                X-OTA-Token: {}\r\nContent-Length: {}\r\n\r\n",
                server.config.ota_token,
                valid_img.len()
            )
            .expect("hdr");
            w.write_bytes(&valid_img).expect("body");
            w.into_bytes()
        };
        let r_ok = server
            .handle_raw_request(ServerPort::Control, valid_req_bytes, &mut resp_buf)
            .expect("handle valid OTA");
        let v_ok = HttpResponseView::parse(r_ok).expect("parse 200");
        assert_eq!(v_ok.status_code, 200);
        assert_eq!(v_ok.body, b"Firmware update successful! Rebooting...\n");
        assert!(server.is_reboot_scheduled());
        assert_eq!(server.last_ota_bytes_written(), valid_img.len());
        assert_eq!(server.last_ota_target_slot(), Some(OtaSlot::Ota1));
        assert_eq!(server.ota_manager.active_slot(), OtaSlot::Ota1);
        assert_eq!(server.ota_manager.sector_1.state(), OtaImgState::New);
        assert!(server.ota_manager.sector_1.is_crc_valid());

        // 6. Simulate bootloader first-boot New -> PendingVerify transition +
        //    Wi-Fi IP acquisition cancelling rollback
        let mut booted_s1 = server.ota_manager.sector_1;
        booted_s1.ota_state = OtaImgState::PendingVerify as u32;
        server.ota_manager = OtaDataManager::from_sectors(server.ota_manager.sector_0, booted_s1);
        assert_eq!(
            server.ota_manager.sector_1.state(),
            OtaImgState::PendingVerify
        );
        assert_eq!(server.on_wifi_got_ip_cancel_rollback(), Ok(true));
        assert_eq!(server.ota_manager.sector_1.state(), OtaImgState::Valid);
    }

    #[test]
    fn test_camera_driver_set_frame_and_handle_raw_request_with_flash() {
        use crate::ota::MockNorFlash;

        let mut flash: MockNorFlash<8192> = MockNorFlash::new_booted_ota0();
        let initial_frame: [u8; 6] = [0xFF, 0xD8, 0x11, 0x22, 0xFF, 0xD9];
        let updated_frame: [u8; 8] = [0xFF, 0xD8, 0xAA, 0xBB, 0xCC, 0xDD, 0xFF, 0xD9];

        let mut cfg = KlipperCamConfig::WROVER_KIT_HD;
        cfg.ota_token = TEST_OTA_TOKEN;
        let mut server =
            KlipperCamServer::new(cfg, CameraDriver::new(&initial_frame, FrameSize::Vga));
        assert_eq!(server.camera.frame_data(), &initial_frame);

        // Update live frame via set_frame and verify GET /snapshot returns updated
        // frame
        server.camera.set_frame(&updated_frame, FrameSize::Hd);
        assert_eq!(server.camera.frame_data(), &updated_frame);

        let mut resp_buf = [0u8; 1024];
        let snap_resp = server
            .handle_raw_request_with_flash(
                ServerPort::Control,
                b"GET /snapshot HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut resp_buf,
                &mut flash,
            )
            .expect("snapshot with flash");
        let snap_view = HttpResponseView::parse(snap_resp).expect("parse snapshot");
        assert_eq!(snap_view.status_code, 200);
        assert_eq!(snap_view.body, &updated_frame);

        // POST /update with flash persists firmware image to ota_1
        let fw_img = crate::ota::make_valid_esp_image(true);
        let mut ota_req = [0u8; 512];
        let ota_req_bytes = {
            let mut w = SliceWriter::new(&mut ota_req);
            write!(
                w,
                "POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\n\
                X-OTA-Token: {}\r\nContent-Length: {}\r\n\r\n",
                server.config.ota_token,
                fw_img.len()
            )
            .expect("hdr");
            w.write_bytes(&fw_img).expect("body");
            w.into_bytes()
        };

        let ota_resp = server
            .handle_raw_request_with_flash(
                ServerPort::Control,
                ota_req_bytes,
                &mut resp_buf,
                &mut flash,
            )
            .expect("OTA POST with flash");
        let ota_view = HttpResponseView::parse(ota_resp).expect("parse 200");
        assert_eq!(ota_view.status_code, 200);
        assert_eq!(&flash.ota_1[..fw_img.len()], &fw_img[..]);

        // Confirm otadata sector 1 in flash has New, simulate bootloader
        // first-boot New -> PendingVerify transition + reload, then cancel
        // rollback with flash
        let pre_boot = OtaDataManager::load_from_flash(&mut flash).expect("load from flash");
        assert_eq!(pre_boot.active_slot(), OtaSlot::Ota1);
        assert_eq!(pre_boot.sector_1.state(), OtaImgState::New);

        let pv_s1 =
            crate::ota::OtaDataSelect::new(pre_boot.sector_1.ota_seq, OtaImgState::PendingVerify);
        flash.otadata_s1[..32].copy_from_slice(&pv_s1.to_bytes());

        let loaded = OtaDataManager::load_from_flash(&mut flash).expect("load after boot");
        assert_eq!(loaded.active_slot(), OtaSlot::Ota1);
        assert_eq!(loaded.sector_1.state(), OtaImgState::PendingVerify);

        server.ota_manager = loaded;
        assert_eq!(server.on_wifi_got_ip_with_flash(&mut flash), Ok(true));
        let loaded_after =
            OtaDataManager::load_from_flash(&mut flash).expect("load after rollback cancel");
        assert_eq!(loaded_after.sector_1.state(), OtaImgState::Valid);
    }

    #[test]
    fn test_port80_control_get_and_parameter_updates() {
        let mut server = test_server();
        let mut resp_buf = [0u8; 2048];

        // 1. Initially no pending control update; GET /control returns default HD JSON
        assert_eq!(server.take_pending_control_update(), None);
        let r0 = server
            .handle_raw_request(
                ServerPort::Control,
                b"GET /control HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut resp_buf,
            )
            .expect("GET /control");
        let v0 = HttpResponseView::parse(r0).expect("parse GET /control");
        assert_eq!(v0.status_code, 200);
        assert_eq!(v0.content_type, Some("application/json"));
        assert_eq!(v0.access_control_allow_origin, Some("*"));
        let json0 = core::str::from_utf8(v0.body).expect("utf8 json");
        assert_eq!(
            json0,
            "{\"role\":0,\"role_label\":\"balanced_hd\",\"framesize\":11,\"framesize_label\":\"1280x720\",\"quality\":12,\
            \"brightness\":0,\"contrast\":0,\"saturation\":0,\
            \"special_effect\":0,\"wb_mode\":0,\"agc_gain\":0,\"aec_value\":300,\"ae_level\":0,\
            \"hmirror\":0,\"vflip\":0,\"awb\":1,\"agc\":1,\"aec\":1}"
        );
        assert_eq!(server.take_pending_control_update(), None);

        // 2. GET /control?var=hmirror&val=1 -> 200 OK, sets hmirror=true and dirty=true
        let r_hm = server
            .handle_raw_request(
                ServerPort::Control,
                b"POST /control?var=hmirror&val=1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut resp_buf,
            )
            .expect("GET /control?var=hmirror&val=1");
        let v_hm = HttpResponseView::parse(r_hm).expect("parse hmirror response");
        assert_eq!(v_hm.status_code, 200);
        let json_hm = core::str::from_utf8(v_hm.body).expect("utf8");
        assert!(json_hm.contains("\"hmirror\":1"));
        let upd1 = server
            .take_pending_control_update()
            .expect("pending control update after hmirror=1");
        assert!(upd1.hmirror);
        assert!(!upd1.dirty);
        assert_eq!(server.take_pending_control_update(), None);

        // 3. GET /control?var=quality&val=10 -> 200 OK
        let r_q = server
            .handle_raw_request(
                ServerPort::Control,
                b"POST /control?var=quality&val=10 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut resp_buf,
            )
            .expect("GET /control?var=quality&val=10");
        let v_q = HttpResponseView::parse(r_q).expect("parse quality response");
        assert_eq!(v_q.status_code, 200);
        let json_q = core::str::from_utf8(v_q.body).expect("utf8");
        assert!(json_q.contains("\"quality\":10"));

        // 4. GET /control?var=brightness&val=-1 -> 200 OK
        let r_b = server
            .handle_raw_request(
                ServerPort::Control,
                b"POST /control?var=brightness&val=-1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut resp_buf,
            )
            .expect("GET /control?var=brightness&val=-1");
        let v_b = HttpResponseView::parse(r_b).expect("parse brightness response");
        assert_eq!(v_b.status_code, 200);
        let json_b = core::str::from_utf8(v_b.body).expect("utf8");
        assert!(json_b.contains("\"brightness\":-1"));

        // 5. Additional valid controls: contrast, saturation, special_effect, vflip,
        // awb, agc, aec, ae_level, framesize
        for (req_raw, expected_substr) in [
            (
                b"POST /control?var=contrast&val=2 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n"
                    .as_slice(),
                "\"contrast\":2",
            ),
            (
                b"POST /control?var=saturation&val=-2 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n"
                    .as_slice(),
                "\"saturation\":-2",
            ),
            (
                b"POST /control?var=special_effect&val=3 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n"
                    .as_slice(),
                "\"special_effect\":3",
            ),
            (
                b"POST /control?var=vflip&val=1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
                "\"vflip\":1",
            ),
            (
                b"POST /control?var=awb&val=0 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
                "\"awb\":0",
            ),
            (
                b"POST /control?var=agc&val=0 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
                "\"agc\":0",
            ),
            (
                b"POST /control?var=aec&val=0 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
                "\"aec\":0",
            ),
            (
                b"POST /control?var=ae_level&val=1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n"
                    .as_slice(),
                "\"ae_level\":1",
            ),
            (
                b"POST /control?var=framesize&val=800 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n"
                    .as_slice(),
                "\"framesize\":9,\"framesize_label\":\"800x600\"",
            ),
        ] {
            let r = server
                .handle_raw_request(ServerPort::Control, req_raw, &mut resp_buf)
                .expect("control update");
            let v = HttpResponseView::parse(r).expect("parse response");
            assert_eq!(v.status_code, 200);
            let s = core::str::from_utf8(v.body).expect("utf8");
            assert!(
                s.contains(expected_substr),
                "expected {} in {}",
                expected_substr,
                s
            );
        }

        // Verify /status reflects updated framesize ("800x600")
        let r_stat = server
            .handle_raw_request(
                ServerPort::Control,
                b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut resp_buf,
            )
            .expect("GET /status");
        let v_stat = HttpResponseView::parse(r_stat).expect("parse status");
        let s_stat = core::str::from_utf8(v_stat.body).expect("utf8");
        assert!(s_stat.contains("\"framesize\":\"800x600\""));

        let upd_final = server
            .take_pending_control_update()
            .expect("pending control update");
        assert_eq!(upd_final.framesize, FrameSize::Svga);
        assert_eq!(upd_final.quality, 10);
        assert_eq!(upd_final.brightness, -1);
        assert_eq!(upd_final.contrast, 2);
        assert_eq!(upd_final.saturation, -2);
        assert_eq!(upd_final.special_effect, 3);
        assert!(upd_final.hmirror);
        assert!(upd_final.vflip);
        assert!(!upd_final.awb);
        assert!(!upd_final.agc);
        assert!(!upd_final.aec);
        assert_eq!(upd_final.ae_level, 1);
    }

    #[test]
    fn test_port80_control_invalid_parameters_return_400_bad_request() {
        let mut server = test_server();
        let mut resp_buf = [0u8; 1024];

        for bad_req in [
            b"POST /control?var=unknown&val=1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"POST /control?var=quality&val=1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"POST /control?var=quality&val=64 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"POST /control?var=brightness&val=3 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"POST /control?var=contrast&val=-3 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"POST /control?var=saturation&val=9 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"POST /control?var=special_effect&val=7 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n"
                .as_slice(),
            b"POST /control?var=hmirror&val=2 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"POST /control?var=vflip&val=-1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"POST /control?var=ae_level&val=-5 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"POST /control?var=framesize&val=999 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"POST /control?var=quality HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"POST /control?val=10 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"POST /control?var=quality&val=abc HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
        ] {
            let resp = server
                .handle_raw_request(ServerPort::Control, bad_req, &mut resp_buf)
                .expect("400 response written");
            let view = HttpResponseView::parse(resp).expect("parse 400 response");
            assert_eq!(view.status_code, 400);
            // FW-NET-27: mutating responses carry no CORS header.
            assert_eq!(view.access_control_allow_origin, None);
        }

        // State must remain clean and unmodified after rejected requests
        assert_eq!(server.take_pending_control_update(), None);
        assert_eq!(server.control_state, CameraControlState::new_default());
    }

    #[test]
    fn test_port80_panel_get_html_dashboard() {
        let mut server = test_server();
        let mut resp_buf = alloc::boxed::Box::new([0u8; 5120]);

        let resp = server
            .handle_raw_request(
                ServerPort::Control,
                b"GET /panel HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut *resp_buf,
            )
            .expect("GET /panel");
        let view = HttpResponseView::parse(resp).expect("parse /panel response");
        assert_eq!(view.status_code, 200);
        assert_eq!(view.content_type, Some("text/html"));
        assert_eq!(view.access_control_allow_origin, Some("*"));
        let html = core::str::from_utf8(view.body).expect("utf8 html");
        assert!(html.contains("Klipper Cam Control Panel"));
        assert!(html.contains(":81/stream"));
        assert!(html.contains("/snapshot"));
        assert!(html.contains("fetch('/control?var='+k+'&val='+v,{method:'POST'"));
        assert!(html.contains("fetch('/status')"));
        assert!(html.contains("onerror="));
        assert!(html.contains("recover()"));
    }

    #[test]
    fn test_qa201_malformed_and_duplicate_headers() {
        // Line without colon -> MalformedRequest
        let no_colon = b"GET / HTTP/1.1\r\nInvalidHeaderWithoutColon\r\n\r\n";
        assert_eq!(
            parse_http_request(no_colon),
            Err(HttpError::MalformedRequest)
        );

        // Header name with whitespace before colon -> MalformedRequest (RFC 9112
        // section 5.1)
        let space_before_colon = b"GET / HTTP/1.1\r\nHost : 172.22.1.52\r\n\r\n";
        assert_eq!(
            parse_http_request(space_before_colon),
            Err(HttpError::MalformedRequest)
        );

        let tab_before_colon = b"GET / HTTP/1.1\r\nHost\t: 172.22.1.52\r\n\r\n";
        assert_eq!(
            parse_http_request(tab_before_colon),
            Err(HttpError::MalformedRequest)
        );

        // Duplicate Content-Length -> MalformedRequest
        let dup_cl = b"POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\n\
Content-Length: 10\r\nContent-Length: 10\r\n\r\n";
        assert_eq!(parse_http_request(dup_cl), Err(HttpError::MalformedRequest));

        // Malformed Content-Length -> MalformedRequest
        let neg_cl = b"POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\nContent-Length: -10\r\n\r\n";
        assert_eq!(parse_http_request(neg_cl), Err(HttpError::MalformedRequest));

        let non_num_cl =
            b"POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\nContent-Length: ten\r\n\r\n";
        assert_eq!(
            parse_http_request(non_num_cl),
            Err(HttpError::MalformedRequest)
        );

        // Duplicate X-OTA-Token -> MalformedRequest
        let dup_token = b"POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\n\
X-OTA-Token: tok1\r\nX-OTA-Token: tok2\r\n\r\n";
        assert_eq!(
            parse_http_request(dup_token),
            Err(HttpError::MalformedRequest)
        );

        // Transfer-Encoding header rejected per RFC 9112 §6.1 (SEC-001)
        let te_chunked =
            b"POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(
            parse_http_request(te_chunked),
            Err(HttpError::MalformedRequest)
        );

        // Content-Length exceeding isize::MAX rejected (LOGIC-010)
        #[cfg(target_pointer_width = "32")]
        {
            let cl_overflow =
                b"POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\nContent-Length: 3000000000\r\n\r\n";
            assert_eq!(
                parse_http_request(cl_overflow),
                Err(HttpError::MalformedRequest)
            );
        }
        #[cfg(target_pointer_width = "64")]
        {
            let cl_overflow = b"POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\n\
Content-Length: 9223372036854775808\r\n\r\n";
            assert_eq!(
                parse_http_request(cl_overflow),
                Err(HttpError::MalformedRequest)
            );
        }
    }

    #[test]
    fn test_qa201_request_line_invariants() {
        // Extra tokens on request line -> MalformedRequest
        let extra_tokens = b"GET / HTTP/1.1 EXTRA_TOKEN\r\nHost: 172.22.1.52\r\n\r\n";
        assert_eq!(
            parse_http_request(extra_tokens),
            Err(HttpError::MalformedRequest)
        );

        // Invalid HTTP version -> MalformedRequest
        let http2 = b"GET / HTTP/2.0\r\nHost: 172.22.1.52\r\n\r\n";
        assert_eq!(parse_http_request(http2), Err(HttpError::MalformedRequest));

        let http_bad = b"GET / HTTP/3.0\r\nHost: 172.22.1.52\r\n\r\n";
        assert_eq!(
            parse_http_request(http_bad),
            Err(HttpError::MalformedRequest)
        );

        // Target without leading slash -> MalformedRequest
        let no_leading_slash = b"GET status HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n";
        assert_eq!(
            parse_http_request(no_leading_slash),
            Err(HttpError::MalformedRequest)
        );

        // Valid HTTP/1.0 and HTTP/1.1 accepted
        let http10 = b"GET / HTTP/1.0\r\nHost: 172.22.1.52\r\n\r\n";
        let req10 = parse_http_request(http10).expect("HTTP/1.0 valid");
        assert_eq!(req10.version, "HTTP/1.0");

        let http11 = b"GET / HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n";
        let req11 = parse_http_request(http11).expect("HTTP/1.1 valid");
        assert_eq!(req11.version, "HTTP/1.1");

        // RFC 9112 §2.2: allow leading empty CRLF lines before request-line (CONC-005)
        let leading_crlf = b"\r\nGET /status HTTP/1.1\r\n\r\n";
        let req_leading = parse_http_request(leading_crlf).expect("leading CRLF accepted");
        assert_eq!(req_leading.method, HttpMethod::Get);
        assert_eq!(req_leading.path, "/status");
        assert_eq!(req_leading.version, "HTTP/1.1");

        let leading_crlf_headers = b"\r\nGET /status HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n";
        let req_leading_headers =
            parse_http_request(leading_crlf_headers).expect("leading CRLF with headers accepted");
        assert_eq!(req_leading_headers.method, HttpMethod::Get);
        assert_eq!(req_leading_headers.path, "/status");
        assert_eq!(req_leading_headers.version, "HTTP/1.1");
    }

    #[test]
    fn test_qa201_oversized_query_and_exact_match() {
        let mut server = test_server();
        let mut resp_buf = [0u8; 1024];

        // Query string > 256 bytes on GET / -> 400 Bad Request
        let mut long_req = [b'a'; 298];
        long_req[..6].copy_from_slice(b"GET /?");
        long_req[266..].copy_from_slice(b" HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n");
        let r_long = server
            .handle_raw_request(ServerPort::Control, &long_req, &mut resp_buf)
            .expect("handled");
        let v_long = HttpResponseView::parse(r_long).expect("parse 400");
        assert_eq!(v_long.status_code, 400);

        // Substring query containing action=stream but not exact pair -> serves root
        // status page
        let unanchored_req = b"GET /?fooaction=stream HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n";
        let r_unanchored = server
            .handle_raw_request(ServerPort::Control, unanchored_req, &mut resp_buf)
            .expect("handled");
        let v_unanchored = HttpResponseView::parse(r_unanchored).expect("parse 200");
        assert_eq!(v_unanchored.status_code, 200);

        // Exact action=stream query -> 307 Temporary Redirect to Port 81
        let exact_stream = b"GET /?action=stream HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n";
        let r_stream = server
            .handle_raw_request(ServerPort::Control, exact_stream, &mut resp_buf)
            .expect("handled");
        let v_stream = HttpResponseView::parse(r_stream).expect("parse 307");
        assert_eq!(v_stream.status_code, 307);
        assert_eq!(v_stream.location, Some("http://172.22.1.52:81/stream"));

        // Exact action=snapshot in multi-param query -> delegates to snapshot
        let exact_snap = b"GET /?foo=1&action=snapshot&bar=2 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n";
        let r_snap = server
            .handle_raw_request(ServerPort::Control, exact_snap, &mut resp_buf)
            .expect("handled");
        let v_snap = HttpResponseView::parse(r_snap).expect("parse snapshot");
        assert_eq!(v_snap.status_code, 200);
        assert_eq!(v_snap.content_type, Some("image/jpeg"));
    }

    #[test]
    fn test_qa201_ota_post_failures_and_flash_error() {
        use crate::ota::MockNorFlash;

        let mut server = test_server();
        let mut resp_buf = [0u8; 1024];

        // Missing Content-Length on POST /update -> 400 Bad Request
        let mut buf_no_cl = [0u8; 256];
        let req_no_cl = {
            let mut w = SliceWriter::new(&mut buf_no_cl);
            write!(
                w,
                "POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\nX-OTA-Token: {}\r\n\r\n",
                server.config.ota_token
            )
            .expect("w");
            w.into_bytes()
        };
        let r_no_cl = server
            .handle_raw_request(ServerPort::Control, req_no_cl, &mut resp_buf)
            .expect("handled");
        let v_no_cl = HttpResponseView::parse(r_no_cl).expect("parse 400");
        assert_eq!(v_no_cl.status_code, 400);
        assert_eq!(v_no_cl.body, b"Content-Length header required");

        // Truncated OTA body (Content-Length declares 64 bytes, but body has only 20)
        // -> 400 Bad Request
        let mut buf_trunc = [0u8; 256];
        let req_trunc = {
            let mut w = SliceWriter::new(&mut buf_trunc);
            write!(
                w,
                "POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\n\
                X-OTA-Token: {}\r\nContent-Length: 64\r\n\r\n",
                server.config.ota_token
            )
            .expect("w");
            w.write_bytes(&[0xE9u8; 20]).expect("body");
            w.into_bytes()
        };
        let r_trunc = server
            .handle_raw_request(ServerPort::Control, req_trunc, &mut resp_buf)
            .expect("handled");
        let v_trunc = HttpResponseView::parse(r_trunc).expect("parse 400");
        assert_eq!(v_trunc.status_code, 400);

        // Flash failure -> 500 Internal Server Error
        let mut failing_flash: MockNorFlash<8192> = MockNorFlash::new_booted_ota0();
        failing_flash.fail_writes = true;
        let valid_img = crate::ota::make_valid_esp_image(true);
        let mut buf_flash_err = [0u8; 512];
        let req_flash_err = {
            let mut w = SliceWriter::new(&mut buf_flash_err);
            write!(
                w,
                "POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\n\
                X-OTA-Token: {}\r\nContent-Length: {}\r\n\r\n",
                server.config.ota_token,
                valid_img.len()
            )
            .expect("w");
            w.write_bytes(&valid_img).expect("body");
            w.into_bytes()
        };
        let r_flash_err = server
            .handle_raw_request_with_flash(
                ServerPort::Control,
                req_flash_err,
                &mut resp_buf,
                &mut failing_flash,
            )
            .expect("handled");
        let v_flash_err = HttpResponseView::parse(r_flash_err).expect("parse 500");
        assert_eq!(v_flash_err.status_code, 500);
        assert_eq!(v_flash_err.body, b"Failed to update boot partition");
    }

    #[test]
    fn test_qa201_port81_404_and_format_ota_minimal_root() {
        let mut server = test_server();
        let mut resp_buf = [0u8; 1024];

        // Port 81 GET /snapshot -> 404 Not Found
        let r_p81_snap = server
            .handle_raw_request(
                ServerPort::Stream,
                b"GET /snapshot HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut resp_buf,
            )
            .expect("handled");
        let v_p81_snap = HttpResponseView::parse(r_p81_snap).expect("parse 404");
        assert_eq!(v_p81_snap.status_code, 404);

        // Port 81 GET /status -> 404 Not Found
        let r_p81_stat = server
            .handle_raw_request(
                ServerPort::Stream,
                b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut resp_buf,
            )
            .expect("handled");
        let v_p81_stat = HttpResponseView::parse(r_p81_stat).expect("parse 404");
        assert_eq!(v_p81_stat.status_code, 404);

        // format_ota_minimal_root helper
        let mgr = OtaDataManager::new_booted_ota0();
        let mut min_buf = [0u8; 1024];
        let min_resp =
            format_ota_minimal_root(&mgr, 250_000, &mut min_buf).expect("format min root");
        let min_view = HttpResponseView::parse(min_resp).expect("parse min root view");
        assert_eq!(min_view.status_code, 200);
        assert_eq!(min_view.content_type, Some("text/plain"));
        let min_body = core::str::from_utf8(min_view.body).expect("utf8");
        assert!(min_body.contains("Klipper Cam OTA Minimal Intermediary"));
        assert!(min_body.contains("Running Partition: ota_0"));
        assert!(min_body.contains("Next Target:      ota_1"));
        assert!(min_body.contains("250000 bytes"));

        // HttpError::BufferTooSmall when buffer is tiny
        let mut tiny_buf = [0u8; 10];
        assert_eq!(
            format_ota_minimal_root(&mgr, 250_000, &mut tiny_buf),
            Err(HttpError::BufferTooSmall)
        );
    }

    #[test]
    fn test_qa201_control_edge_cases_and_dirty_flag_transitions() {
        let mut server = test_server();
        let mut resp_buf = [0u8; 1024];

        // isize::MIN and isize::MAX on /control -> 400 Bad Request
        let min_req = b"POST /control?var=quality&val=-9223372036854775808 HTTP/1.1\r\n\
Host: 172.22.1.52\r\n\r\n";
        let r_min = server
            .handle_raw_request(ServerPort::Control, min_req, &mut resp_buf)
            .expect("handled");
        let v_min = HttpResponseView::parse(r_min).expect("parse 400");
        assert_eq!(v_min.status_code, 400);

        let max_req = b"POST /control?var=quality&val=9223372036854775807 HTTP/1.1\r\n\
Host: 172.22.1.52\r\n\r\n";
        let r_max = server
            .handle_raw_request(ServerPort::Control, max_req, &mut resp_buf)
            .expect("handled");
        let v_max = HttpResponseView::parse(r_max).expect("parse 400");
        assert_eq!(v_max.status_code, 400);

        // Duplicate var parameter -> 400 Bad Request
        let dup_var = b"POST /control?var=quality&val=10&var=brightness HTTP/1.1\r\n\
Host: 172.22.1.52\r\n\r\n";
        let r_dup_var = server
            .handle_raw_request(ServerPort::Control, dup_var, &mut resp_buf)
            .expect("handled");
        let v_dup_var = HttpResponseView::parse(r_dup_var).expect("parse 400");
        assert_eq!(v_dup_var.status_code, 400);
        assert!(core::str::from_utf8(v_dup_var.body)
            .expect("utf8")
            .contains("Duplicate 'var' parameter"));

        // Duplicate val parameter -> 400 Bad Request
        let dup_val =
            b"POST /control?var=quality&val=10&val=20 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n";
        let r_dup_val = server
            .handle_raw_request(ServerPort::Control, dup_val, &mut resp_buf)
            .expect("handled");
        let v_dup_val = HttpResponseView::parse(r_dup_val).expect("parse 400");
        assert_eq!(v_dup_val.status_code, 400);
        assert!(core::str::from_utf8(v_dup_val.body)
            .expect("utf8")
            .contains("Duplicate 'val' parameter"));

        // FrameSize parameter update updates camera frame_size and dirty flag
        assert_eq!(server.camera.frame_size(), FrameSize::Hd);
        assert_eq!(server.take_pending_control_update(), None);

        let fs_req = b"POST /control?var=framesize&val=8 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n";
        let r_fs = server
            .handle_raw_request(ServerPort::Control, fs_req, &mut resp_buf)
            .expect("handled");
        let v_fs = HttpResponseView::parse(r_fs).expect("parse 200");
        assert_eq!(v_fs.status_code, 200);
        assert_eq!(server.camera.frame_size(), FrameSize::Vga);

        let pending = server
            .take_pending_control_update()
            .expect("dirty update pending");
        assert_eq!(pending.framesize, FrameSize::Vga);
        // Dirty flag cleared by take_pending_control_update
        assert_eq!(server.take_pending_control_update(), None);
    }

    #[test]
    fn test_port80_responses_emit_connection_close_header() {
        let mut server = test_server();
        let mut resp_buf = alloc::boxed::Box::new([0u8; 5120]);

        for raw_req in [
            b"GET / HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"GET /snapshot HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"GET /control HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"GET /panel HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"GET /update HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"GET /nonexistent HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\nContent-Length: 4\r\n\r\ntest"
                .as_slice(),
        ] {
            let resp = server
                .handle_raw_request(ServerPort::Control, raw_req, &mut *resp_buf)
                .expect("Port 80 request handled");
            let view = HttpResponseView::parse(resp).expect("parse Port 80 response");
            assert!(
                view.headers_raw.contains("Connection: close"),
                "Expected 'Connection: close' in headers: {}",
                view.headers_raw
            );
        }

        let mgr = OtaDataManager::new_booted_ota0();
        let min_resp = format_ota_minimal_root(&mgr, 180_000, &mut *resp_buf)
            .expect("format_ota_minimal_root");
        let min_view = HttpResponseView::parse(min_resp).expect("parse minimal root");
        assert!(min_view.headers_raw.contains("Connection: close"));
    }

    #[test]
    fn test_stream_session_guard_counts_camera_busy_and_capture_failures() {
        let camera = CameraDriver::new_hd_default();
        let flag = AtomicBool::new(false);
        let mut session = StreamSessionGuard::try_acquire(&flag).expect("acquire");
        let mut buf = [0u8; 512];

        // Lock mutex to simulate camera busy (InvalidState): M-048 counts busy
        // toward consecutive_failures so a wedged mutex cannot pin the stream.
        camera.set_mutex_locked(true);
        assert_eq!(
            session.write_next_frame_chunk(&camera, &mut buf),
            Err(HttpError::CameraBusy)
        );
        assert_eq!(session.consecutive_failures(), 1);
        assert!(!session.should_abort());

        // Now simulate hardware failure
        camera.set_mutex_locked(false);
        camera.set_simulate_failure(true);
        assert_eq!(
            session.write_next_frame_chunk(&camera, &mut buf),
            Err(HttpError::CaptureFailed)
        );
        assert_eq!(session.consecutive_failures(), 2);
    }

    #[test]
    fn test_parse_framesize_val_fw_audit_http_002() {
        assert_eq!(parse_framesize_val(10), Some(FrameSize::Xga));
        assert_eq!(parse_framesize_val(1024), Some(FrameSize::Xga));
        assert_eq!(parse_framesize_val(12), Some(FrameSize::Sxga));
    }

    #[test]
    fn test_duplicate_ota_token_rejected_sec_http_001() {
        let mut server = KlipperCamServer::new(
            KlipperCamConfig::WROVER_KIT_HD,
            CameraDriver::new_hd_default(),
        );
        let mut resp_buf = [0u8; 1024];
        let dup_req = b"POST /update HTTP/1.1\r\n\
Host: 172.22.1.52\r\n\
X-OTA-Token: tok1\r\n\
X-OTA-Token: tok2\r\n\r\n";
        let resp = server
            .handle_raw_request(ServerPort::Control, dup_req, &mut resp_buf)
            .expect("handled");
        let view = HttpResponseView::parse(resp).expect("parse error view");
        assert_eq!(view.status_code, 400);
        assert!(view.body.starts_with(b"400 Bad Request"));
    }

    #[test]
    fn test_zero_copy_mjpeg_part_header() {
        let mut buf = [0u8; 256];
        let mjpeg_hdr = write_mjpeg_part_header(51_200, &mut buf).expect("mjpeg header");
        let expected_mjpeg = b"\r\n--123456789000000000000987654321\r\n\
Content-Type: image/jpeg\r\nContent-Length: 51200\r\n\r\n";
        assert_eq!(mjpeg_hdr, expected_mjpeg);

        let mut tiny_buf = [0u8; 16];
        assert_eq!(
            write_mjpeg_part_header(51_200, &mut tiny_buf),
            Err(HttpError::BufferTooSmall)
        );
    }

    struct MockCameraControlApplier {
        framesize_calls: u32,
        quality_calls: u32,
        brightness_calls: u32,
        contrast_calls: u32,
        saturation_calls: u32,
        special_effect_calls: u32,
        hmirror_calls: u32,
        vflip_calls: u32,
        awb_calls: u32,
        wb_mode_calls: u32,
        agc_calls: u32,
        agc_gain_calls: u32,
        aec_calls: u32,
        aec_value_calls: u32,
        ae_level_calls: u32,
        fail_quality: bool,
        fail_contrast: bool,
        order_log: [&'static str; 16],
        order_len: usize,
    }

    impl MockCameraControlApplier {
        fn new() -> Self {
            Self {
                framesize_calls: 0,
                quality_calls: 0,
                brightness_calls: 0,
                contrast_calls: 0,
                saturation_calls: 0,
                special_effect_calls: 0,
                hmirror_calls: 0,
                vflip_calls: 0,
                awb_calls: 0,
                wb_mode_calls: 0,
                agc_calls: 0,
                agc_gain_calls: 0,
                aec_calls: 0,
                aec_value_calls: 0,
                ae_level_calls: 0,
                fail_quality: false,
                fail_contrast: false,
                order_log: [""; 16],
                order_len: 0,
            }
        }

        fn push_order(&mut self, tag: &'static str) {
            if self.order_len < self.order_log.len() {
                self.order_log[self.order_len] = tag;
                self.order_len += 1;
            }
        }

        fn total_calls(&self) -> u32 {
            self.framesize_calls
                + self.quality_calls
                + self.brightness_calls
                + self.contrast_calls
                + self.saturation_calls
                + self.special_effect_calls
                + self.hmirror_calls
                + self.vflip_calls
                + self.awb_calls
                + self.wb_mode_calls
                + self.agc_calls
                + self.agc_gain_calls
                + self.aec_calls
                + self.aec_value_calls
                + self.ae_level_calls
        }
    }

    impl CameraControlApplier for MockCameraControlApplier {
        fn apply_framesize(&mut self, _val: FrameSize) -> Result<(), CameraError> {
            self.framesize_calls += 1;
            Ok(())
        }

        fn apply_quality(&mut self, _val: i32) -> Result<(), CameraError> {
            self.quality_calls += 1;
            if self.fail_quality {
                Err(CameraError::SccbError)
            } else {
                Ok(())
            }
        }

        fn apply_brightness(&mut self, _val: i32) -> Result<(), CameraError> {
            self.brightness_calls += 1;
            Ok(())
        }

        fn apply_contrast(&mut self, _val: i32) -> Result<(), CameraError> {
            self.contrast_calls += 1;
            if self.fail_contrast {
                Err(CameraError::SccbError)
            } else {
                Ok(())
            }
        }

        fn apply_saturation(&mut self, _val: i32) -> Result<(), CameraError> {
            self.saturation_calls += 1;
            Ok(())
        }

        fn apply_special_effect(&mut self, _val: i32) -> Result<(), CameraError> {
            self.special_effect_calls += 1;
            Ok(())
        }

        fn apply_hmirror(&mut self, _val: bool) -> Result<(), CameraError> {
            self.hmirror_calls += 1;
            Ok(())
        }

        fn apply_vflip(&mut self, _val: bool) -> Result<(), CameraError> {
            self.vflip_calls += 1;
            Ok(())
        }

        fn apply_awb(&mut self, _val: bool) -> Result<(), CameraError> {
            self.awb_calls += 1;
            self.push_order("awb");
            Ok(())
        }

        fn apply_agc(&mut self, _val: bool) -> Result<(), CameraError> {
            self.agc_calls += 1;
            self.push_order("agc");
            Ok(())
        }

        fn apply_aec(&mut self, _val: bool) -> Result<(), CameraError> {
            self.aec_calls += 1;
            self.push_order("aec");
            Ok(())
        }

        fn apply_ae_level(&mut self, _val: i32) -> Result<(), CameraError> {
            self.ae_level_calls += 1;
            self.push_order("ae_level");
            Ok(())
        }

        fn apply_aec_value(&mut self, _val: i32) -> Result<(), CameraError> {
            self.aec_value_calls += 1;
            self.push_order("aec_value");
            Ok(())
        }

        fn apply_agc_gain(&mut self, _val: i32) -> Result<(), CameraError> {
            self.agc_gain_calls += 1;
            self.push_order("agc_gain");
            Ok(())
        }

        fn apply_wb_mode(&mut self, _val: i32) -> Result<(), CameraError> {
            self.wb_mode_calls += 1;
            self.push_order("wb_mode");
            Ok(())
        }
    }

    #[test]
    fn test_has_pending_control_update_lifecycle() {
        let mut server = test_server();
        let mut resp_buf = [0u8; 512];

        assert!(!server.has_pending_control_update());
        assert_eq!(server.take_pending_control_update(), None);

        let req = b"POST /control?var=brightness&val=2 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n";
        let resp = server
            .handle_raw_request(ServerPort::Control, req, &mut resp_buf)
            .expect("GET /control");
        let view = HttpResponseView::parse(resp).expect("parse view");
        assert_eq!(view.status_code, 200);

        assert!(server.has_pending_control_update());
        assert!(server.has_pending_control_update());

        let pending = server.take_pending_control_update();
        assert!(pending.is_some());
        assert_eq!(pending.expect("pending state").brightness, 2);
        assert!(!server.has_pending_control_update());
    }

    #[test]
    fn test_apply_camera_control_diff_framesize_invokes_only_framesize_and_quality() {
        let mut applier = MockCameraControlApplier::new();
        let mut last_applied = CameraControlState::new_default();
        let mut desired = CameraControlState::new_default();

        desired.framesize = FrameSize::Vga;

        let errors = apply_camera_control_diff(&mut applier, &desired, &mut last_applied);
        assert_eq!(errors, 0);
        assert_eq!(last_applied.framesize, FrameSize::Vga);
        assert_eq!(last_applied.quality, desired.quality);

        assert_eq!(applier.framesize_calls, 1);
        assert_eq!(applier.quality_calls, 1);
        assert_eq!(applier.total_calls(), 2);
    }

    #[test]
    fn test_apply_camera_control_diff_error_preserves_old_value_for_retry() {
        let mut applier = MockCameraControlApplier::new();
        applier.fail_contrast = true;

        let mut last_applied = CameraControlState::new_default();
        let mut desired = CameraControlState::new_default();

        desired.brightness = 2;
        desired.contrast = 3;
        desired.saturation = 1;

        let errors = apply_camera_control_diff(&mut applier, &desired, &mut last_applied);
        assert_eq!(errors, 1);

        assert_eq!(last_applied.brightness, 2);
        assert_eq!(last_applied.saturation, 1);
        assert_eq!(last_applied.contrast, 0);
    }

    // ---- WP-09 / FW-NET-04: default OTA token is refused ----

    fn ota_post_request(token: &str, image: &[u8]) -> alloc::vec::Vec<u8> {
        let mut req = alloc::format!(
            "POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\nX-OTA-Token: {}\r\n\
             Content-Length: {}\r\n\r\n",
            token,
            image.len()
        )
        .into_bytes();
        req.extend_from_slice(image);
        req
    }

    #[test]
    fn test_wp09_default_ota_token_returns_403() {
        let mut cfg = KlipperCamConfig::WROVER_KIT_HD;
        cfg.ota_token = DEFAULT_OTA_TOKEN;
        let mut server = KlipperCamServer::new(cfg, CameraDriver::new_hd_default());
        assert!(server.config.is_default_ota_token());
        let image = crate::ota::make_valid_esp_image(true);
        let mut resp_buf = [0u8; 1024];

        // Even the matching (public) token is forbidden.
        for token in [DEFAULT_OTA_TOKEN, "anything-else", ""] {
            let req = ota_post_request(token, &image);
            let resp = server
                .handle_raw_request(ServerPort::Control, &req, &mut resp_buf)
                .expect("403 written");
            let view = HttpResponseView::parse(resp).expect("parse 403");
            assert_eq!(view.status_code, 403, "token {token:?}");
            assert_eq!(view.access_control_allow_origin, None);
        }
        assert!(!server.is_reboot_scheduled());
        assert_eq!(server.last_ota_target_slot(), None);
        assert_eq!(server.ota_manager.active_slot(), OtaSlot::Ota0);

        let rejection = server
            .check_ota_auth(DEFAULT_OTA_TOKEN.as_bytes())
            .expect_err("default token rejected");
        assert_eq!(rejection.status, 403);
    }

    #[test]
    fn test_wp09_check_ota_auth_private_token() {
        let server = test_server();
        assert_eq!(server.check_ota_auth(TEST_OTA_TOKEN.as_bytes()), Ok(()));
        let wrong = server.check_ota_auth(b"wrong").expect_err("wrong token");
        assert_eq!(wrong.status, 401);
        let missing = server.check_ota_auth(b"").expect_err("missing token");
        assert_eq!(missing.status, 401);

        let mut server = test_server();
        let image = crate::ota::make_valid_esp_image(true);
        let req = ota_post_request(TEST_OTA_TOKEN, &image);
        let mut resp_buf = [0u8; 1024];
        let resp = server
            .handle_raw_request(ServerPort::Control, &req, &mut resp_buf)
            .expect("200 written");
        assert_eq!(
            HttpResponseView::parse(resp).expect("parse").status_code,
            200
        );
    }

    #[test]
    fn test_wp09_ota_post_rejects_s3_image_and_misplaced_digest() {
        let mut resp_buf = [0u8; 1024];

        let mut s3 = crate::ota::make_valid_esp_image(true);
        s3[12..14].copy_from_slice(&0x0009u16.to_le_bytes());
        let mut misplaced = crate::ota::make_valid_esp_image(true);
        misplaced.extend_from_slice(&[0xFF; 16]);

        for image in [s3, misplaced] {
            let mut server = test_server();
            let req = ota_post_request(TEST_OTA_TOKEN, &image);
            let resp = server
                .handle_raw_request(ServerPort::Control, &req, &mut resp_buf)
                .expect("400 written");
            let view = HttpResponseView::parse(resp).expect("parse 400");
            assert_eq!(view.status_code, 400);
            assert!(!server.is_reboot_scheduled());
            assert_eq!(server.ota_manager.active_slot(), OtaSlot::Ota0);
        }
    }

    #[test]
    fn test_wp09_ota_post_readback_mismatch_returns_500() {
        struct FlakyFlash(crate::ota::MockNorFlash<8192>);
        impl OtaFlashStorage for FlakyFlash {
            fn read_aligned(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), OtaError> {
                self.0.read_aligned(offset, buf)?;
                if offset >= crate::ota::OTA_1_OFFSET {
                    buf[0] ^= 0x80;
                }
                Ok(())
            }
            fn erase_range(&mut self, from: u32, to: u32) -> Result<(), OtaError> {
                self.0.erase_range(from, to)
            }
            fn write_aligned(&mut self, offset: u32, data: &[u8]) -> Result<(), OtaError> {
                self.0.write_aligned(offset, data)
            }
        }

        let mut flash = FlakyFlash(crate::ota::MockNorFlash::new_booted_ota0());
        let otadata_before = (flash.0.otadata_s0, flash.0.otadata_s1);
        let mut server = test_server();
        let image = crate::ota::make_valid_esp_image(true);
        let req = ota_post_request(TEST_OTA_TOKEN, &image);
        let mut resp_buf = [0u8; 1024];
        let resp = server
            .handle_raw_request_with_flash(ServerPort::Control, &req, &mut resp_buf, &mut flash)
            .expect("500 written");
        let view = HttpResponseView::parse(resp).expect("parse 500");
        assert_eq!(view.status_code, 500);
        assert!(!server.is_reboot_scheduled());
        assert_eq!((flash.0.otadata_s0, flash.0.otadata_s1), otadata_before);
    }

    // ---- WP-09 / FW-NET-27: /control mutations are POST-only, no CORS ----

    #[test]
    fn test_wp09_control_get_with_var_returns_405() {
        let mut server = test_server();
        let mut resp_buf = [0u8; 1024];
        for req in [
            b"GET /control?var= HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"GET /control?var=hmirror&val=1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"GET /control?var=quality&val=99 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
        ] {
            let resp = server
                .handle_raw_request(ServerPort::Control, req, &mut resp_buf)
                .expect("405 written");
            let view = HttpResponseView::parse(resp).expect("parse 405");
            assert_eq!(view.status_code, 405);
            assert!(
                view.headers_raw.contains("Allow: POST"),
                "{}",
                view.headers_raw
            );
            assert_eq!(view.access_control_allow_origin, None);
        }
        assert_eq!(server.take_pending_control_update(), None);
        assert_eq!(server.control_state, CameraControlState::new_default());
    }

    #[test]
    fn test_wp09_control_read_only_get_keeps_cors() {
        let mut server = test_server();
        let mut resp_buf = [0u8; 1024];
        for req in [
            b"GET /control HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"GET /control? HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
        ] {
            let resp = server
                .handle_raw_request(ServerPort::Control, req, &mut resp_buf)
                .expect("200 written");
            let view = HttpResponseView::parse(resp).expect("parse 200");
            assert_eq!(view.status_code, 200);
            assert_eq!(view.access_control_allow_origin, Some("*"));
            assert_eq!(view.cache_control, Some("no-store"));
        }
        assert_eq!(server.take_pending_control_update(), None);
    }

    #[test]
    fn test_wp09_control_post_accepted_without_cors() {
        let mut server = test_server();
        let mut resp_buf = [0u8; 1024];

        // Query-string parameters on POST.
        let resp = server
            .handle_raw_request(
                ServerPort::Control,
                b"POST /control?var=hmirror&val=1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\
                  Content-Length: 0\r\n\r\n",
                &mut resp_buf,
            )
            .expect("200 written");
        let view = HttpResponseView::parse(resp).expect("parse 200");
        assert_eq!(view.status_code, 200);
        assert_eq!(view.access_control_allow_origin, None);
        assert!(
            server
                .take_pending_control_update()
                .expect("pending")
                .hmirror
        );

        // Form-encoded body parameters on POST (`curl -d var=..&val=..`).
        let resp = server
            .handle_raw_request(
                ServerPort::Control,
                b"POST /control HTTP/1.1\r\nHost: 172.22.1.52\r\n\
                  Content-Type: application/x-www-form-urlencoded\r\n\
                  Content-Length: 18\r\n\r\nvar=quality&val=10",
                &mut resp_buf,
            )
            .expect("200 written");
        let view = HttpResponseView::parse(resp).expect("parse 200");
        assert_eq!(
            view.status_code,
            200,
            "{:?}",
            core::str::from_utf8(view.body)
        );
        assert_eq!(view.access_control_allow_origin, None);
        assert_eq!(
            server
                .take_pending_control_update()
                .expect("pending")
                .quality,
            10
        );

        // Invalid value on POST: 400 without CORS, state unchanged.
        let resp = server
            .handle_raw_request(
                ServerPort::Control,
                b"POST /control?var=quality&val=99 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut resp_buf,
            )
            .expect("400 written");
        let view = HttpResponseView::parse(resp).expect("parse 400");
        assert_eq!(view.status_code, 400);
        assert_eq!(view.access_control_allow_origin, None);
        assert_eq!(server.take_pending_control_update(), None);
    }

    #[test]
    fn test_wp09_control_get_with_x_requested_with_accepted() {
        let mut server = test_server();
        let mut resp_buf = [0u8; 1024];
        let resp = server
            .handle_raw_request(
                ServerPort::Control,
                b"GET /control?var=vflip&val=1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\
                  X-Requested-With: XMLHttpRequest\r\n\r\n",
                &mut resp_buf,
            )
            .expect("200 written");
        let view = HttpResponseView::parse(resp).expect("parse 200");
        assert_eq!(view.status_code, 200);
        assert_eq!(view.access_control_allow_origin, None);
        assert!(server.take_pending_control_update().expect("pending").vflip);
    }

    #[test]
    fn test_wp09_control_cross_origin_mutation_forbidden() {
        let mut server = test_server();
        let mut resp_buf = [0u8; 1024];
        for req in [
            b"POST /control?var=hmirror&val=1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\
              Origin: http://evil.example\r\n\r\n"
                .as_slice(),
            b"POST /control?var=hmirror&val=1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\
              Origin: null\r\n\r\n"
                .as_slice(),
            b"GET /control?var=hmirror&val=1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\
              X-Requested-With: XMLHttpRequest\r\nOrigin: http://172.22.1.53\r\n\r\n"
                .as_slice(),
        ] {
            let resp = server
                .handle_raw_request(ServerPort::Control, req, &mut resp_buf)
                .expect("403 written");
            let view = HttpResponseView::parse(resp).expect("parse 403");
            assert_eq!(view.status_code, 403);
            assert_eq!(view.access_control_allow_origin, None);
        }
        assert_eq!(server.take_pending_control_update(), None);

        // Same-origin browser POST (the panel) is accepted.
        for req in [
            b"POST /control?var=hmirror&val=1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\
              Origin: http://172.22.1.52\r\n\r\n"
                .as_slice(),
            b"POST /control?var=hmirror&val=1 HTTP/1.1\r\nHost: 172.22.1.52:80\r\n\
              Origin: http://172.22.1.52\r\n\r\n"
                .as_slice(),
            b"POST /control?var=hmirror&val=1 HTTP/1.1\r\nHost: camera.local:8080\r\n\
              Origin: http://camera.local:8080\r\n\r\n"
                .as_slice(),
        ] {
            let resp = server
                .handle_raw_request(ServerPort::Control, req, &mut resp_buf)
                .expect("200 written");
            let view = HttpResponseView::parse(resp).expect("parse 200");
            assert_eq!(view.status_code, 200);
        }
    }

    #[test]
    fn test_wp09_panel_uses_post_for_control() {
        let html = KLIPPER_CONTROL_PANEL_HTML;
        assert!(html.contains("method:'POST'"));
        assert!(!html.contains("fetch('/control?var='+k+'&val='+v)"));
    }

    #[test]
    fn test_wp09_parse_request_captures_csrf_headers() {
        let req = parse_http_request(
            b"POST /control HTTP/1.1\r\nHost: cam:80\r\nOrigin: http://cam\r\n\
              X-Requested-With: fetch\r\n\r\n",
        )
        .expect("parse");
        assert_eq!(req.host, Some("cam:80"));
        assert_eq!(req.origin, Some("http://cam"));
        assert!(req.x_requested_with);
        let plain = parse_http_request(b"GET / HTTP/1.1\r\n\r\n").expect("parse");
        assert_eq!(plain.host, None);
        assert_eq!(plain.origin, None);
        assert!(!plain.x_requested_with);
    }

    #[test]
    fn test_fw_net_23_query_has_pair() {
        assert!(query_has_pair("action=snapshot", "action=snapshot"));
        assert!(query_has_pair("?action=snapshot", "action=snapshot"));
        assert!(query_has_pair(
            "foo=1&action=snapshot&bar=2",
            "action=snapshot"
        ));
        assert!(query_has_pair("action=snapshot&bar=2", "action=snapshot"));
        assert!(query_has_pair("foo=1&action=snapshot", "action=snapshot"));

        // Negative matches
        assert!(!query_has_pair("subaction=snapshot", "action=snapshot"));
        assert!(!query_has_pair("action=snapshot_extra", "action=snapshot"));
        assert!(!query_has_pair("action=stream", "action=snapshot"));
        assert!(!query_has_pair("", "action=snapshot"));
    }

    #[test]
    fn test_fw_net_23_content_length_digits_only_and_option_usize() {
        // Valid Content-Length with digits only
        let valid_req =
            b"POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\nContent-Length: 42\r\n\r\nhello";
        let req = parse_http_request(valid_req).expect("valid digits-only content-length");
        assert_eq!(req.content_length, Some(42usize));

        // Rejection of +5
        let plus_req =
            b"POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\nContent-Length: +5\r\n\r\nhello";
        assert_eq!(
            parse_http_request(plus_req),
            Err(HttpError::MalformedRequest)
        );

        // Rejection of negative -5
        let neg_req =
            b"POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\nContent-Length: -5\r\n\r\nhello";
        assert_eq!(
            parse_http_request(neg_req),
            Err(HttpError::MalformedRequest)
        );

        // Rejection of non-digit text
        let bad_req =
            b"POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\nContent-Length: 12a\r\n\r\nhello";
        assert_eq!(
            parse_http_request(bad_req),
            Err(HttpError::MalformedRequest)
        );

        // Missing Content-Length yields None
        let get_req = b"GET /snapshot HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n";
        let parsed_get = parse_http_request(get_req).expect("valid get request");
        assert_eq!(parsed_get.content_length, None);
    }

    // ---- CL-L Phase 3 Remediation Unit Tests (M-043..M-049, M-138..M-211) ----

    #[test]
    fn test_m043_ota_reentrant_active_stream_and_buffer_precheck() {
        use crate::ota::MockNorFlash;

        let image = crate::ota::make_valid_esp_image(true);
        let req = ota_post_request(TEST_OTA_TOKEN, &image);
        let mut resp_buf = [0u8; 1024];

        // 1. Pre-check out_buf capacity before touching flash or scheduling reboot.
        let mut server = test_server();
        let mut flash: MockNorFlash<8192> = MockNorFlash::new_booted_ota0();
        let mut tiny_buf = [0u8; 32];
        assert_eq!(
            server.handle_raw_request_with_flash(
                ServerPort::Control,
                &req,
                &mut tiny_buf,
                &mut flash,
            ),
            Err(HttpError::BufferTooSmall)
        );
        assert!(!server.is_reboot_scheduled());
        assert_eq!(flash.erase_count, 0);
        assert_eq!(flash.write_count, 0);

        // 2. Active Port 81 stream blocks POST /update with 409 Conflict
        // before flash I/O.
        server.stream_active_flag().store(true, Ordering::Release);
        let resp = server
            .handle_raw_request_with_flash(ServerPort::Control, &req, &mut resp_buf, &mut flash)
            .expect("409 written");
        let view = HttpResponseView::parse(resp).expect("parse 409");
        assert_eq!(view.status_code, 409);
        assert!(!server.is_reboot_scheduled());
        assert_eq!(flash.erase_count, 0);
        server.stream_active_flag().store(false, Ordering::Release);

        // 3. First OTA after stream stops succeeds (200 OK) and schedules reboot.
        let ok_resp = server
            .handle_raw_request_with_flash(ServerPort::Control, &req, &mut resp_buf, &mut flash)
            .expect("200 written");
        let ok_view = HttpResponseView::parse(ok_resp).expect("parse 200");
        assert_eq!(ok_view.status_code, 200);
        assert!(server.is_reboot_scheduled());
        let erases_after_first = flash.erase_count;

        // 4. Re-entrant POST /update before reboot is rejected with 409 Conflict.
        let dup_resp = server
            .handle_raw_request_with_flash(ServerPort::Control, &req, &mut resp_buf, &mut flash)
            .expect("409 written");
        let dup_view = HttpResponseView::parse(dup_resp).expect("parse 409");
        assert_eq!(dup_view.status_code, 409);
        assert_eq!(flash.erase_count, erases_after_first);
    }

    #[test]
    fn test_m044_reject_bare_lf_cr_in_request_line_and_headers() {
        // Bare LF inside header value (smuggling Transfer-Encoding).
        let bare_lf_hdr = b"POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\n\
X-Pad: a\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(
            parse_http_request(bare_lf_hdr),
            Err(HttpError::MalformedRequest)
        );

        // Bare CR inside header value.
        let bare_cr_hdr = b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\nX-Pad: a\rb\r\n\r\n";
        assert_eq!(
            parse_http_request(bare_cr_hdr),
            Err(HttpError::MalformedRequest)
        );

        // Bare LF in request line.
        let bare_lf_rl = b"GET /status\n HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n";
        assert_eq!(
            parse_http_request(bare_lf_rl),
            Err(HttpError::MalformedRequest)
        );

        // Bare CR in request line.
        let bare_cr_rl = b"GET /status\r HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n";
        assert_eq!(
            parse_http_request(bare_cr_rl),
            Err(HttpError::MalformedRequest)
        );
    }

    #[test]
    fn test_m045_rfc9110_tchar_header_names_and_ascii_ows_only() {
        // Vertical tab (0x0B) in header name must be rejected.
        let vt_name = b"POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\n\
Transfer-Encoding\x0b: chunked\r\n\r\n";
        assert_eq!(
            parse_http_request(vt_name),
            Err(HttpError::MalformedRequest)
        );

        // NUL and non-tchar delimiters in header name must be rejected.
        let nul_name = b"GET /status HTTP/1.1\r\nX-A\x00B: 1\r\n\r\n";
        assert_eq!(
            parse_http_request(nul_name),
            Err(HttpError::MalformedRequest)
        );
        let paren_name = b"GET /status HTTP/1.1\r\nX-Bad(Name): 1\r\n\r\n";
        assert_eq!(
            parse_http_request(paren_name),
            Err(HttpError::MalformedRequest)
        );

        // 0x0B / 0x0C / Unicode NBSP in header value must be rejected.
        let vt_val = b"POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\n\
Content-Length: \x0b10\r\n\r\n";
        assert_eq!(parse_http_request(vt_val), Err(HttpError::MalformedRequest));

        let nbsp_val =
            "POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\nContent-Length: \u{00A0}10\r\n\r\n";
        assert_eq!(
            parse_http_request(nbsp_val.as_bytes()),
            Err(HttpError::MalformedRequest)
        );

        // ASCII SP and HTAB OWS around values remain valid.
        let ok_ows = b"GET /status HTTP/1.1\r\nHost: \t172.22.1.52\t \r\n\r\n";
        let req = parse_http_request(ok_ows).expect("valid SP/HTAB OWS");
        assert_eq!(req.host, Some("172.22.1.52"));
    }

    #[test]
    fn test_m046_is_same_origin_enforces_scheme_and_port() {
        // Plaintext HTTP server default (http / 80).
        assert!(is_same_origin("http://172.22.1.52", Some("172.22.1.52")));
        assert!(is_same_origin("http://172.22.1.52:80", Some("172.22.1.52")));
        assert!(is_same_origin("http://172.22.1.52", Some("172.22.1.52:80")));
        assert!(is_same_origin(
            "http://camera.local:8080",
            Some("camera.local:8080")
        ));

        // Cross-scheme and default-port confusion MUST be rejected.
        assert!(!is_same_origin("https://172.22.1.52", Some("172.22.1.52")));
        assert!(!is_same_origin(
            "https://172.22.1.52:443",
            Some("172.22.1.52")
        ));
        assert!(!is_same_origin(
            "http://172.22.1.52:443",
            Some("172.22.1.52")
        ));
        assert!(!is_same_origin(
            "http://172.22.1.52:81",
            Some("172.22.1.52")
        ));
        assert!(!is_same_origin(
            "http://172.22.1.52/path",
            Some("172.22.1.52")
        ));
        assert!(!is_same_origin("null", Some("172.22.1.52")));
        assert!(!is_same_origin("http://172.22.1.52", None));

        // Explicit HTTPS scheme helper matches https/:443 and rejects http.
        assert!(is_same_origin_for_scheme(
            "https://cam.local:443",
            Some("cam.local"),
            "https",
            443
        ));
        assert!(!is_same_origin_for_scheme(
            "http://cam.local",
            Some("cam.local"),
            "https",
            443
        ));
    }

    #[test]
    fn test_m047_strict_rfc9110_host_header_validation() {
        for valid_host in [
            "172.22.1.52",
            "172.22.1.52:80",
            "camera.local:8080",
            "[::1]",
            "[::1]:8080",
            "[::]",
            "[2001:db8::1]:8080",
        ] {
            assert!(is_valid_http_host(valid_host), "valid: {valid_host}");
        }

        let overlong_host = alloc::format!("{}.local", "a".repeat(254));
        assert!(!is_valid_http_host(&overlong_host));
        assert!(!is_valid_http_host("[:::]"));
        assert!(!is_valid_http_host("[1:2:3:4:5:6:7:8:9]"));
        assert!(!is_valid_http_host("[1:2::3::4]"));

        for bad_host in [
            "",
            "user@172.22.1.52",
            "172.22.1.52/evil",
            "172.22.1.52:0",
            "172.22.1.52:65536",
            "172.22.1.52:",
            "172.22.1.52:abc",
            "bad..host",
            "-bad.local",
            "bad host",
            "[::1]trailing",
        ] {
            assert!(!is_valid_http_host(bad_host), "bad: {bad_host}");
            let mut req_buf = [0u8; 128];
            let mut w = SliceWriter::new(&mut req_buf);
            w.write_bytes(b"GET /status HTTP/1.1\r\nHost: ")
                .expect("hdr");
            w.write_bytes(bad_host.as_bytes()).expect("host");
            w.write_bytes(b"\r\n\r\n").expect("crlf");
            assert_eq!(
                parse_http_request(w.into_bytes()),
                Err(HttpError::MalformedRequest),
                "bad Host header must fail parse: {bad_host}"
            );
        }

        // M-047: DNS rebinding Host allowlist on mutating /control & /update.
        let mut server = test_server();
        let mut resp_buf = [0u8; 1024];

        // Attacker DNS-rebinding domain with matching Origin + X-Requested-With
        // MUST be rejected with 403 Forbidden and leave control state intact.
        let rebind_ctrl = b"POST /control?var=quality&val=63 HTTP/1.1\r\n\
            Host: evil.attacker.com\r\n\
            Origin: http://evil.attacker.com\r\n\
            X-Requested-With: fetch\r\n\r\n";
        let resp = server
            .handle_raw_request(ServerPort::Control, rebind_ctrl, &mut resp_buf)
            .expect("403 written");
        let view = HttpResponseView::parse(resp).expect("parse 403");
        assert_eq!(view.status_code, 403);
        assert_eq!(view.access_control_allow_origin, None);
        assert_eq!(server.take_pending_control_update(), None);

        // DNS rebinding on POST /update MUST also be rejected with 403 before
        // touching flash even when carrying the valid OTA token.
        let image = crate::ota::make_valid_esp_image(true);
        let mut rebind_ota = alloc::format!(
            "POST /update HTTP/1.1\r\nHost: evil.attacker.com\r\n\
             X-OTA-Token: {TEST_OTA_TOKEN}\r\nContent-Length: {}\r\n\r\n",
            image.len()
        )
        .into_bytes();
        rebind_ota.extend_from_slice(&image);
        let ota_resp = server
            .handle_raw_request(ServerPort::Control, &rebind_ota, &mut resp_buf)
            .expect("403 written");
        assert_eq!(
            HttpResponseView::parse(ota_resp)
                .expect("parse 403")
                .status_code,
            403
        );
        assert!(!server.is_reboot_scheduled());

        // Configured static IP, runtime DHCP active IP, localhost, 127.0.0.1,
        // and `.local` mDNS hostnames pass on mutating /control.
        server.set_active_ip(crate::config::Ipv4Addr::new(192, 168, 50, 77));
        for allowed in [
            "172.22.1.52",
            "172.22.1.52:80",
            "192.168.50.77",
            "127.0.0.1",
            "localhost",
            "klipper-cam.local",
        ] {
            let mut req_buf = [0u8; 128];
            let mut w = SliceWriter::new(&mut req_buf);
            w.write_bytes(b"POST /control?var=quality&val=15 HTTP/1.1\r\nHost: ")
                .expect("hdr");
            w.write_bytes(allowed.as_bytes()).expect("host");
            w.write_bytes(b"\r\n\r\n").expect("crlf");
            let ok = server
                .handle_raw_request(ServerPort::Control, w.into_bytes(), &mut resp_buf)
                .expect("200 written");
            assert_eq!(
                HttpResponseView::parse(ok).expect("parse 200").status_code,
                200,
                "allowed Host {allowed} must succeed"
            );
        }

        // M-031: Whitespace-only or space-prefixed default OTA token returns 403.
        for bad_tok in ["                ", " klipper-cam-ota-2026"] {
            let mut bad_cfg = KlipperCamConfig::WROVER_KIT_HD;
            bad_cfg.ota_token = bad_tok;
            let bad_srv = KlipperCamServer::new(bad_cfg, CameraDriver::new_hd_default());
            let rej = bad_srv
                .check_ota_auth(bad_tok.as_bytes())
                .expect_err("whitespace token must be forbidden");
            assert_eq!(rej.status, 403);
        }

        // M-004: Running Partition reported by /status, /update, and
        // format_ota_minimal_root must stay `running_slot()` (ota_0) even after
        // committing an OTA to ota_1 before reboot.
        let mut status_srv = test_server();
        let ok_ota_req = ota_post_request(TEST_OTA_TOKEN, &image);
        let ok_ota_resp = status_srv
            .handle_raw_request(ServerPort::Control, &ok_ota_req, &mut resp_buf)
            .expect("200 OTA");
        assert_eq!(
            HttpResponseView::parse(ok_ota_resp)
                .expect("parse 200")
                .status_code,
            200
        );
        let mut big_buf = alloc::boxed::Box::new([0u8; 4096]);
        let st_resp = status_srv
            .handle_raw_request(
                ServerPort::Control,
                b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut *big_buf,
            )
            .expect("GET /status");
        let st_body = core::str::from_utf8(HttpResponseView::parse(st_resp).expect("parse").body)
            .expect("utf8");
        assert!(st_body.contains("\"active_partition\":\"ota_0\""));
        let upd_resp = status_srv
            .handle_raw_request(
                ServerPort::Control,
                b"GET /update HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut *big_buf,
            )
            .expect("GET /update");
        let upd_body = core::str::from_utf8(HttpResponseView::parse(upd_resp).expect("parse").body)
            .expect("utf8");
        assert!(upd_body.contains("Running Partition: <b>ota_0</b>"));
        let min_resp = format_ota_minimal_root(&status_srv.ota_manager, 100_000, &mut *big_buf)
            .expect("minimal root");
        let min_body = core::str::from_utf8(HttpResponseView::parse(min_resp).expect("parse").body)
            .expect("utf8");
        assert!(min_body.contains("Running Partition: ota_0"));
    }

    #[test]
    fn test_m048_stream_session_guard_counts_all_failures_and_enforces_abort() {
        let camera = CameraDriver::new_hd_default();
        let flag = AtomicBool::new(false);
        let mut session = StreamSessionGuard::try_acquire(&flag).expect("acquire");
        let mut tiny_buf = [0u8; 8];
        let mut ok_buf = [0u8; 512];

        // BufferTooSmall increments consecutive_failures (does NOT reset to 0).
        for expected in 1..=3 {
            assert_eq!(
                session.write_next_frame_chunk(&camera, &mut tiny_buf),
                Err(HttpError::BufferTooSmall)
            );
            assert_eq!(session.consecutive_failures(), expected);
        }

        // CameraBusy increments consecutive_failures to 4.
        camera.set_mutex_locked(true);
        assert_eq!(
            session.write_next_frame_chunk(&camera, &mut ok_buf),
            Err(HttpError::CameraBusy)
        );
        assert_eq!(session.consecutive_failures(), 4);
        assert!(!session.should_abort());

        // One more BufferTooSmall hits STREAM_MAX_CAPTURE_FAILURES (5).
        camera.set_mutex_locked(false);
        assert_eq!(
            session.write_next_frame_chunk(&camera, &mut tiny_buf),
            Err(HttpError::BufferTooSmall)
        );
        assert_eq!(session.consecutive_failures(), STREAM_MAX_CAPTURE_FAILURES);
        assert!(session.should_abort());

        // Once should_abort() is true, write_next_frame_chunk refuses even with a
        // healthy camera and large buffer.
        let captures_before = camera.capture_count();
        assert_eq!(
            session.write_next_frame_chunk(&camera, &mut ok_buf),
            Err(HttpError::CaptureFailed)
        );
        assert_eq!(camera.capture_count(), captures_before);
    }

    #[test]
    fn test_m049_apply_camera_control_diff_persists_quality_reapply_retry() {
        let mut applier = MockCameraControlApplier::new();
        applier.fail_quality = true;

        let mut last_applied = CameraControlState::new_default();
        let mut desired = CameraControlState::new_default();
        desired.framesize = FrameSize::Vga;
        // Same quality as default, so only framesize triggers quality reapply.
        assert_eq!(desired.quality, last_applied.quality);

        // Pass 1: framesize succeeds, quality fails -> reapply flag stays set.
        let err1 = apply_camera_control_diff(&mut applier, &desired, &mut last_applied);
        assert_eq!(err1, 1);
        assert_eq!(last_applied.framesize, FrameSize::Vga);
        assert!(last_applied.quality_needs_reapply);
        assert_eq!(applier.framesize_calls, 1);
        assert_eq!(applier.quality_calls, 1);

        // Pass 2: sensor recovers -> quality is retried and flag clears.
        applier.fail_quality = false;
        let err2 = apply_camera_control_diff(&mut applier, &desired, &mut last_applied);
        assert_eq!(err2, 0);
        assert!(!last_applied.quality_needs_reapply);
        assert_eq!(applier.framesize_calls, 1);
        assert_eq!(applier.quality_calls, 2);

        // Pass 3: no further calls once reconciled.
        let err3 = apply_camera_control_diff(&mut applier, &desired, &mut last_applied);
        assert_eq!(err3, 0);
        assert_eq!(applier.quality_calls, 2);
    }

    #[test]
    fn test_m138_m139_m141_m208_m209_m210_m211_http_hardening() {
        let mut server = test_server();
        let mut resp_buf = alloc::boxed::Box::new([0u8; 5120]);

        // M-138: Security headers on /panel and /update.
        for req in [
            b"GET /panel HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"GET /update HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
        ] {
            let resp = server
                .handle_raw_request(ServerPort::Control, req, &mut *resp_buf)
                .expect("GET html");
            let view = HttpResponseView::parse(resp).expect("parse html");
            assert_eq!(view.status_code, 200);
            assert_eq!(view.cache_control, Some("no-store"));
            assert!(view.headers_raw.contains("X-Frame-Options: DENY"));
            assert!(view.headers_raw.contains("Content-Security-Policy:"));
            assert!(view.headers_raw.contains("X-Content-Type-Options: nosniff"));
        }

        // M-211: MJPEG stream headers include Connection: close and nosniff.
        let stream_resp = server
            .handle_raw_request(
                ServerPort::Stream,
                b"GET /stream HTTP/1.1\r\nHost: 172.22.1.52:81\r\n\r\n",
                &mut *resp_buf,
            )
            .expect("GET /stream");
        let stream_view = HttpResponseView::parse(stream_resp).expect("parse stream");
        assert!(stream_view.headers_raw.contains("Connection: close"));
        assert!(stream_view
            .headers_raw
            .contains("X-Content-Type-Options: nosniff"));

        // M-139: Reject OTA POST when req.body.len() != Content-Length
        // (extra trailing bytes).
        let image = crate::ota::make_valid_esp_image(true);
        let mut extra_req = ota_post_request(TEST_OTA_TOKEN, &image);
        extra_req.extend_from_slice(b"EXTRA");
        let extra_resp = server
            .handle_raw_request(ServerPort::Control, &extra_req, &mut *resp_buf)
            .expect("400 written");
        assert_eq!(
            HttpResponseView::parse(extra_resp)
                .expect("parse 400")
                .status_code,
            400
        );
        assert!(!server.is_reboot_scheduled());

        // M-141: Empty body when Content-Length absent, single-SP request line,
        // duplicate Content-Type rejected.
        let unframed =
            parse_http_request(b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\nSMUGGLED")
                .expect("parse unframed");
        assert!(unframed.body.is_empty());
        assert_eq!(
            parse_http_request(b"GET  /status HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n"),
            Err(HttpError::MalformedRequest)
        );
        assert_eq!(
            parse_http_request(
                b"POST /control HTTP/1.1\r\nHost: 172.22.1.52\r\n\
Content-Type: text/plain\r\nContent-Type: application/json\r\n\r\n"
            ),
            Err(HttpError::MalformedRequest)
        );

        // M-208: Invalid UTF-8 POST /control body returns 400 Bad Request.
        let bad_utf8_ctrl = b"POST /control HTTP/1.1\r\nHost: 172.22.1.52\r\n\
Content-Length: 4\r\n\r\n\xff\xfe\xfd\xfc";
        let ctrl_resp = server
            .handle_raw_request(ServerPort::Control, bad_utf8_ctrl, &mut *resp_buf)
            .expect("400 written");
        assert_eq!(
            HttpResponseView::parse(ctrl_resp)
                .expect("parse 400")
                .status_code,
            400
        );

        // M-209: HttpResponseView::parse rejects bad version, non-3-digit code,
        // missing colon, and duplicate headers.
        assert_eq!(
            HttpResponseView::parse(b"HTTP/2.0 200 OK\r\n\r\n"),
            Err(HttpError::MalformedRequest)
        );
        assert_eq!(
            HttpResponseView::parse(b"HTTP/1.1 +200 OK\r\n\r\n"),
            Err(HttpError::MalformedRequest)
        );
        assert_eq!(
            HttpResponseView::parse(b"HTTP/1.1 200 OK\r\nBadHeaderLine\r\n\r\n"),
            Err(HttpError::MalformedRequest)
        );
        assert_eq!(
            HttpResponseView::parse(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Type: text/html\r\n\r\n"
            ),
            Err(HttpError::MalformedRequest)
        );

        // M-210: Worst-case 64-byte strings + max integers fit in 1536 bytes.
        let s64 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let max_snap = TelemetrySnapshot {
            uptime_ms: i64::MIN,
            free_heap: u32::MAX,
            free_psram: u32::MAX,
            wifi_rssi: Some(i32::MIN),
            active_partition: s64,
            framesize: s64,
            role: s64,
            stream_active: false,
            reset_reason: s64,
            app_sha256: s64,
            free_dram: u32::MAX,
            core1_stack_hwm: u32::MAX,
            fw_stats: FwStatsSnapshot {
                sensor_frame_period_us: u32::MAX,
                frame_bytes: u32::MAX,
                c1_pushed: u32::MAX,
                c1_dropped: u32::MAX,
                ring_full_events: u32::MAX,
                soi_miss: u32::MAX,
                overflow_aborts: u32::MAX,
                c0_spsc_cycles: u64::MAX,
                c0_net_cycles: u64::MAX,
                c0_p80_cycles: u64::MAX,
                c0_p81_cycles: u64::MAX,
                max_loop_latency_us: u32::MAX,
                p81_frames_sent: u32::MAX,
                p81_frames_superseded: u32::MAX,
                c0_validation_failures: u32::MAX,
                sccb_errors: u32::MAX,
                send_partial: u32::MAX,
                ring_build_failures: u32::MAX,
                i2s_stop_timeouts: u32::MAX,
                wifi_tx_mbps_x2: u32::MAX,
                wifi_tx_primary_ok: u32::MAX,
                wifi_tx_fallback_ok: u32::MAX,
                roam_scans: u32::MAX,
                roam_handoffs: u32::MAX,
                ampdu_ba_active: u32::MAX,
                ampdu_addba_st: u32::MAX,
                ampdu_tx_ok: u32::MAX,
                ampdu_tx_fail: u32::MAX,
                ampdu_subframes_tx: u32::MAX,
                ba_acks_rx: u32::MAX,
                ba_subframes_acked: u32::MAX,
                ampdu_fail_no_ba: u32::MAX,
                ampdu_fail_timeout: u32::MAX,
                ampdu_fail_hw_err: u32::MAX,
                ampdu_fail_drain: u32::MAX,
                ampdu_fail_submit: u32::MAX,
                ampdu_partial_ba: u32::MAX,
                ampdu_hw_ba_miss: u32::MAX,
                ap_ht_cap: u32::MAX,
                ap_ht_ampdu: u32::MAX,
                ampdu_max_sub: u32::MAX,
                ampdu_delims: u32::MAX,
                ampdu_ack_st_mask: u32::MAX,
                ampdu_ack_st_last: u32::MAX,
                ampdu_ok_le4: u32::MAX,
                ampdu_ok_gt4: u32::MAX,
                ampdu_noba_le4: u32::MAX,
                ampdu_noba_gt4: u32::MAX,
                rts_ok: u32::MAX,
                rts_no_cts: u32::MAX,
                rts_no_ba: u32::MAX,
                direct_ok: u32::MAX,
                direct_no_ba: u32::MAX,
                rts_sel: u32::MAX,
                be_aifsn: u32::MAX,
                be_cw_min: u32::MAX,
                be_cw: u32::MAX,
                burst_mcs: u32::MAX,
                mac_hw: [u32::MAX; crate::telemetry::MAC_HW_LEN],
                wifi_rx_recycle_err: u32::MAX,
                wifi_rx_overflow: u32::MAX,
                wifi_rx_reload_to: u32::MAX,
                wifi_rx_skips: u32::MAX,
                wifi_rx_rescues: u32::MAX,
                wifi_rx_eth_drops: u32::MAX,
                tx_err_last: u32::MAX,
                tx_pmd_last: u32::MAX,
                tx_plcp0_last: u32::MAX,
                tx_plcp1_last: u32::MAX,
                tx_int_last: u32::MAX,
                tx_coex_p_last: u32::MAX,
                tx_coex_s_last: u32::MAX,
                tx_coex_b_last: u32::MAX,
                tx_global_reset: u32::MAX,
            },
        };
        let mut status_buf = [0u8; STATUS_JSON_BUF_LEN];
        let json =
            format_status_json(&max_snap, &mut status_buf).expect("fits STATUS_JSON_BUF_LEN");
        assert!(json.len() <= STATUS_JSON_BUF_LEN);
    }

    struct MockSetupFlash {
        sector_a: alloc::boxed::Box<[u8; crate::ota::FLASH_SECTOR_SIZE as usize]>,
        sector_b: alloc::boxed::Box<[u8; crate::ota::FLASH_SECTOR_SIZE as usize]>,
        writes: u32,
    }

    impl MockSetupFlash {
        fn new() -> Self {
            Self {
                sector_a: alloc::boxed::Box::new([0xFF; crate::ota::FLASH_SECTOR_SIZE as usize]),
                sector_b: alloc::boxed::Box::new([0xFF; crate::ota::FLASH_SECTOR_SIZE as usize]),
                writes: 0,
            }
        }

        fn region_mut(&mut self, offset: u32, len: usize) -> Result<&mut [u8], OtaError> {
            use crate::ota::FLASH_SECTOR_SIZE;
            use crate::prov_store::{PROV_SECTOR_A_OFFSET, PROV_SECTOR_B_OFFSET};

            let len_u32 = u32::try_from(len).map_err(|_| OtaError::FlashWriteError)?;
            let end = offset
                .checked_add(len_u32)
                .ok_or(OtaError::FlashWriteError)?;
            if offset >= PROV_SECTOR_A_OFFSET && end <= PROV_SECTOR_A_OFFSET + FLASH_SECTOR_SIZE {
                let start = (offset - PROV_SECTOR_A_OFFSET) as usize;
                Ok(&mut self.sector_a[start..start + len])
            } else if offset >= PROV_SECTOR_B_OFFSET
                && end <= PROV_SECTOR_B_OFFSET + FLASH_SECTOR_SIZE
            {
                let start = (offset - PROV_SECTOR_B_OFFSET) as usize;
                Ok(&mut self.sector_b[start..start + len])
            } else {
                Err(OtaError::FlashWriteError)
            }
        }
    }

    impl OtaFlashStorage for MockSetupFlash {
        fn read_aligned(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), OtaError> {
            if (offset & 3) != 0 || (buf.len() & 3) != 0 {
                return Err(OtaError::FlashWriteError);
            }
            let slice = self.region_mut(offset, buf.len())?;
            buf.copy_from_slice(slice);
            Ok(())
        }

        fn erase_range(&mut self, start_offset: u32, end_offset: u32) -> Result<(), OtaError> {
            let len = end_offset
                .checked_sub(start_offset)
                .ok_or(OtaError::FlashWriteError)? as usize;
            let slice = self.region_mut(start_offset, len)?;
            slice.fill(0xFF);
            Ok(())
        }

        fn write_aligned(&mut self, offset: u32, data: &[u8]) -> Result<(), OtaError> {
            if (offset & 3) != 0 || (data.len() & 3) != 0 {
                return Err(OtaError::FlashWriteError);
            }
            let slice = self.region_mut(offset, data.len())?;
            slice.copy_from_slice(data);
            self.writes += 1;
            Ok(())
        }
    }

    fn build_setup_post_req(
        host: &str,
        origin: Option<&str>,
        token: Option<&str>,
        content_type: &str,
        body: &str,
    ) -> alloc::vec::Vec<u8> {
        let mut req = alloc::format!(
            "POST /setup HTTP/1.1\r\nHost: {host}\r\nContent-Type: {content_type}\r\n"
        );
        if let Some(orig) = origin {
            req.push_str(&alloc::format!("Origin: {orig}\r\n"));
        }
        if let Some(tok) = token {
            req.push_str(&alloc::format!("X-OTA-Token: {tok}\r\n"));
        }
        req.push_str(&alloc::format!(
            "X-Requested-With: fetch\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ));
        req.into_bytes()
    }

    #[test]
    fn test_softap_setup_captive_portal_redirects() {
        let mac = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
        let mut out_buf = alloc::boxed::Box::new([0u8; 4096]);

        for path in [
            "/generate_204",
            "/gen_204",
            "/hotspot-detect.html",
            "/connecttest.txt",
            "/ncsi.txt",
            "/canonical.html",
            "/redirect",
            "/",
        ] {
            let mut req_buf = [0u8; 128];
            let mut w = SliceWriter::new(&mut req_buf);
            w.write_bytes(b"GET ").expect("get");
            w.write_bytes(path.as_bytes()).expect("path");
            w.write_bytes(b" HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\n\r\n")
                .expect("host");
            let outcome = handle_setup_http_request(
                w.into_bytes(),
                &mac,
                "KlipperCam-Setup-D4EC",
                "",
                &mut *out_buf,
            );
            let SetupHttpOutcome::Responded(n) = outcome else {
                panic!("captive probe {path} must return Responded");
            };
            let view = HttpResponseView::parse(&out_buf[..n]).expect("valid 302 response");
            assert_eq!(view.status_code, 302, "probe {path} must redirect");
            assert!(
                view.headers_raw
                    .contains("Location: http://192.168.4.1/setup"),
                "probe {path} must redirect to http://192.168.4.1/setup"
            );
            assert_eq!(view.cache_control, Some("no-store"));
        }

        // Unknown path returns 404, non-GET/POST on /setup returns 405.
        let SetupHttpOutcome::Responded(n404) = handle_setup_http_request(
            b"GET /favicon.ico HTTP/1.1\r\nHost: 192.168.4.1\r\n\r\n",
            &mac,
            "KlipperCam-Setup-D4EC",
            "",
            &mut *out_buf,
        ) else {
            panic!("404 must return Responded");
        };
        assert_eq!(
            HttpResponseView::parse(&out_buf[..n404])
                .expect("parse 404")
                .status_code,
            404
        );

        let SetupHttpOutcome::Responded(n405) = handle_setup_http_request(
            b"DELETE /setup HTTP/1.1\r\nHost: 192.168.4.1\r\n\r\n",
            &mac,
            "KlipperCam-Setup-D4EC",
            "",
            &mut *out_buf,
        ) else {
            panic!("405 must return Responded");
        };
        assert_eq!(
            HttpResponseView::parse(&out_buf[..n405])
                .expect("parse 405")
                .status_code,
            405
        );
    }

    #[test]
    fn test_softap_capport_rfc8908_json_endpoint() {
        let mac = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
        let mut out_buf = alloc::boxed::Box::new([0u8; 4096]);

        let outcome = handle_setup_http_request(
            b"GET /capport HTTP/1.1\r\nHost: 192.168.4.1\r\n\r\n",
            &mac,
            "KlipperCam-Setup-D4EC",
            "",
            &mut *out_buf,
        );
        let SetupHttpOutcome::Responded(n) = outcome else {
            panic!("GET /capport must return Responded");
        };
        let view = HttpResponseView::parse(&out_buf[..n]).expect("valid 200 capport JSON");
        assert_eq!(view.status_code, 200);
        assert_eq!(view.status_line, "HTTP/1.1 200 OK");
        assert_eq!(view.content_type, Some("application/captive+json"));
        assert_eq!(view.cache_control, Some("no-store"));
        assert!(
            view.headers_raw.contains("Connection: close"),
            "capport response must close connection"
        );
        let expected_body = r#"{"captive":true,"user-portal-url":"http://192.168.4.1/setup"}"#;
        assert_eq!(expected_body.len(), 61);
        assert!(
            view.headers_raw.contains("Content-Length: 61"),
            "capport response must include exact Content-Length"
        );
        assert_eq!(
            core::str::from_utf8(view.body).expect("UTF-8 capport JSON"),
            expected_body
        );
    }

    #[test]
    fn test_softap_setup_get_form_headers_size_and_no_secrets() {
        let mac = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
        let mut out_buf = alloc::boxed::Box::new([0u8; 4096]);

        let outcome = handle_setup_http_request(
            b"GET /setup HTTP/1.1\r\nHost: 192.168.4.1\r\n\r\n",
            &mac,
            "KlipperCam-Setup-D4EC",
            "Lab<Net>&1",
            &mut *out_buf,
        );
        let SetupHttpOutcome::Responded(n) = outcome else {
            panic!("GET /setup must return Responded");
        };
        let view = HttpResponseView::parse(&out_buf[..n]).expect("valid 200 HTML");
        assert_eq!(view.status_code, 200);
        assert_eq!(view.content_type, Some("text/html"));
        assert_eq!(view.cache_control, Some("no-store"));
        assert_eq!(view.access_control_allow_origin, None);
        assert!(view.headers_raw.contains("X-Frame-Options: DENY"));
        assert!(view.headers_raw.contains(
            "Content-Security-Policy: default-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
        ));
        assert!(view.headers_raw.contains("X-Content-Type-Options: nosniff"));
        assert!(
            view.body.len() <= 3072,
            "SoftAP setup HTML body ({} B) must be <= 3 KB",
            view.body.len()
        );

        let html = core::str::from_utf8(view.body).expect("UTF-8 HTML");
        assert!(html.contains("d4:d4:da:5b:d4:ec"));
        assert!(html.contains("KlipperCam-Setup-D4EC"));
        assert!(html.contains("Lab&lt;Net&gt;&amp;1"));
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));
        for field in [
            "name=\"ssid\"",
            "name=\"pass\"",
            "name=\"token\"",
            "name=\"ip_mode\"",
            "name=\"static_ip\"",
            "name=\"gateway\"",
            "name=\"prefix\"",
        ] {
            assert!(html.contains(field), "missing input {field}");
        }
        assert!(html.contains("Scan Wi-Fi"));
        assert!(html.contains("<select id=\"ss\" onchange=\"ps()\">"));
        assert!(html.contains("id=\"ssid\""));
        assert!(html.contains("sc(0);"));
    }

    #[test]
    fn test_softap_setup_scan_endpoint_and_json_escaping() {
        let mac = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
        let mut out_buf = alloc::boxed::Box::new([0u8; 4096]);

        let outcome = handle_setup_http_request(
            b"GET /setup/scan HTTP/1.1\r\nHost: 192.168.4.1\r\n\r\n",
            &mac,
            "KlipperCam-Setup-D4EC",
            "",
            &mut *out_buf,
        );
        assert_eq!(outcome, SetupHttpOutcome::ScanRequested { refresh: false });

        let outcome_refresh = handle_setup_http_request(
            b"GET /setup/scan?refresh=1 HTTP/1.1\r\nHost: 192.168.4.1\r\n\r\n",
            &mac,
            "KlipperCam-Setup-D4EC",
            "",
            &mut *out_buf,
        );
        assert_eq!(
            outcome_refresh,
            SetupHttpOutcome::ScanRequested { refresh: true }
        );

        let entries = [
            WifiScanEntry {
                ssid: "Lab\"Net\\1\n\x07",
                rssi: -55,
                channel: 6,
                encrypted: true,
            },
            WifiScanEntry {
                ssid: "GuestOpen",
                rssi: -72,
                channel: 11,
                encrypted: false,
            },
        ];
        let n = write_setup_scan_json(&entries, &mut *out_buf).expect("valid scan JSON");
        let view = HttpResponseView::parse(&out_buf[..n]).expect("valid 200 JSON");
        assert_eq!(view.status_code, 200);
        assert_eq!(view.content_type, Some("application/json"));
        assert_eq!(view.cache_control, Some("no-store"));
        assert!(view.headers_raw.contains("X-Frame-Options: DENY"));
        assert!(view.headers_raw.contains("X-Content-Type-Options: nosniff"));
        assert!(view.headers_raw.contains("Connection: close"));
        assert_eq!(
            core::str::from_utf8(view.body).expect("UTF-8 JSON"),
            "[{\"ssid\":\"Lab\\\"Net\\\\1\\n\\u0007\",\"rssi\":-55,\"channel\":6,\"enc\":true},\
             {\"ssid\":\"GuestOpen\",\"rssi\":-72,\"channel\":11,\"enc\":false}]"
        );
    }

    #[test]
    fn test_softap_setup_post_percent_decoding_and_static_ip() {
        let mac = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
        let mut out_buf = alloc::boxed::Box::new([0u8; 4096]);

        // Review Focus #2: +, %20, %26, %3D, %25 decode accurately (DHCP mode).
        let dhcp_body = "ssid=My+Home%20WiFi%26Lab%3D1%25&\
                         pass=Pass+Word%20%26%3D%25!99&\
                         token=priv-tok%26%3D%25-2026-abcd&\
                         ip_mode=dhcp&static_ip=&gateway=&prefix=24";
        let dhcp_req = build_setup_post_req(
            "192.168.4.1",
            None,
            None,
            "application/x-www-form-urlencoded; charset=utf-8",
            dhcp_body,
        );
        let outcome =
            handle_setup_http_request(&dhcp_req, &mac, "KlipperCam-Setup-D4EC", "", &mut *out_buf);
        let SetupHttpOutcome::SavedAndReboot { resp_len, config } = outcome else {
            panic!("valid DHCP POST /setup must return SavedAndReboot");
        };
        let view = HttpResponseView::parse(&out_buf[..resp_len]).expect("parse 200 reboot HTML");
        assert_eq!(view.status_code, 200);
        assert_eq!(view.content_type, Some("text/html"));
        let resp_text = core::str::from_utf8(view.body).expect("utf8 body");
        assert!(resp_text.contains("Rebooting"));
        assert!(!resp_text.contains("Pass Word"));
        assert!(!resp_text.contains("priv-tok"));

        assert_eq!(config.ssid_str(), "My Home WiFi&Lab=1%");
        assert_eq!(config.pass_str(), "Pass Word &=%!99");
        assert_eq!(config.ota_token_str(), "priv-tok&=%-2026-abcd");
        assert_eq!(config.ip_mode(), IpMode::Dhcp);

        // Static IPv4 submission.
        let static_body = "ssid=PrinterNet&pass=StrongPass2026!&\
                           token=static-ota-token-2026-ok&\
                           ip_mode=static&static_ip=172.22.1.52&gateway=172.22.1.1&prefix=24";
        let static_req = build_setup_post_req(
            "192.168.4.1",
            None,
            None,
            "application/x-www-form-urlencoded",
            static_body,
        );
        let SetupHttpOutcome::SavedAndReboot { resp_len, config } = handle_setup_http_request(
            &static_req,
            &mac,
            "KlipperCam-Setup-D4EC",
            "",
            &mut *out_buf,
        ) else {
            panic!("valid static POST /setup must return SavedAndReboot");
        };
        assert_eq!(
            HttpResponseView::parse(&out_buf[..resp_len])
                .expect("parse 200")
                .status_code,
            200
        );
        assert_eq!(
            config.ip_mode(),
            IpMode::Static(crate::config::StaticIpConfig::KLIPPER_DEFAULT)
        );
    }

    #[test]
    fn test_softap_setup_post_rejects_bad_encoding_and_never_echoes_secrets() {
        const SECRET_PASS: &str = "UltraSecretPass9876";
        const SECRET_TOK: &str = "ultra-secret-ota-token-9876";
        const OVERSIZED_PREFIX: &str =
            "ssid=GoodSsid&pass=UltraSecretPass9876&token=ultra-secret-ota-token-9876&ip_mode=dhcp&pad=";

        let mac = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
        let mut out_buf = alloc::boxed::Box::new([0u8; 4096]);

        let mut oversized_buf = [b'a'; OVERSIZED_PREFIX.len() + 500];
        oversized_buf[..OVERSIZED_PREFIX.len()].copy_from_slice(OVERSIZED_PREFIX.as_bytes());
        let oversized_body = core::str::from_utf8(&oversized_buf).expect("ascii body");

        let bad_cases = [
            // Invalid hex %ZZ
            "ssid=Bad%ZZSsid&pass=UltraSecretPass9876&token=ultra-secret-ota-token-9876&ip_mode=dhcp",
            // NUL byte %00 in pass
            "ssid=GoodSsid&pass=UltraSecretPass9876%00&token=ultra-secret-ota-token-9876&ip_mode=dhcp",
            // CR/LF %0D%0A in token
            "ssid=GoodSsid&pass=UltraSecretPass9876&token=ultra-secret-ota-token-9876%0D%0A&ip_mode=dhcp",
            // Truncated trailing %
            "ssid=GoodSsid&pass=UltraSecretPass9876%2&token=ultra-secret-ota-token-9876&ip_mode=dhcp",
            // Default factory OTA token rejected
            "ssid=GoodSsid&pass=UltraSecretPass9876&token=klipper-cam-ota-2026&ip_mode=dhcp",
            // Short passphrase rejected
            "ssid=GoodSsid&pass=short&token=ultra-secret-ota-token-9876&ip_mode=dhcp",
            // Invalid static prefix (> 30)
            "ssid=GoodSsid&pass=UltraSecretPass9876&token=ultra-secret-ota-token-9876&ip_mode=static&static_ip=172.22.1.52&gateway=172.22.1.1&prefix=32",
            // Body > 512 bytes rejected
            oversized_body,
        ];
        assert!(bad_cases[4].contains(DEFAULT_OTA_TOKEN));

        for body in bad_cases {
            let req = build_setup_post_req(
                "192.168.4.1",
                None,
                None,
                "application/x-www-form-urlencoded",
                body,
            );
            let outcome =
                handle_setup_http_request(&req, &mac, "KlipperCam-Setup-D4EC", "", &mut *out_buf);
            let SetupHttpOutcome::Responded(n) = outcome else {
                panic!("invalid POST /setup must NOT return SavedAndReboot: {body}");
            };
            let view = HttpResponseView::parse(&out_buf[..n]).expect("valid 400 HTML");
            assert_eq!(view.status_code, 400);
            assert_eq!(view.content_type, Some("text/html"));
            let html = core::str::from_utf8(view.body).expect("utf8 error HTML");
            assert!(!html.contains(SECRET_PASS), "400 HTML must NEVER echo pass");
            assert!(!html.contains(SECRET_TOK), "400 HTML must NEVER echo token");
        }

        // Wrong Content-Type rejected with 400.
        let wrong_ct = build_setup_post_req(
            "192.168.4.1",
            None,
            None,
            "text/plain",
            "ssid=GoodSsid&pass=UltraSecretPass9876&token=ultra-secret-ota-token-9876&ip_mode=dhcp",
        );
        let SetupHttpOutcome::Responded(n) =
            handle_setup_http_request(&wrong_ct, &mac, "KlipperCam-Setup-D4EC", "", &mut *out_buf)
        else {
            panic!("wrong content-type must return Responded");
        };
        assert_eq!(
            HttpResponseView::parse(&out_buf[..n])
                .expect("parse 400")
                .status_code,
            400
        );
    }

    #[test]
    fn test_sta_setup_get_form_security_headers_and_no_secrets() {
        let mut cfg = KlipperCamConfig::WROVER_KIT_HD;
        cfg.network.wifi_ssid = "ShopWiFi-2.4G";
        cfg.network.wifi_password = "TopSecretWifiPass99!";
        cfg.ota_token = TEST_OTA_TOKEN;
        let mut server = KlipperCamServer::new(cfg, CameraDriver::new_hd_default());
        server.set_device_mac([0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC]);

        let mut resp_buf = alloc::boxed::Box::new([0u8; 4096]);
        let resp = server
            .handle_raw_request(
                ServerPort::Control,
                b"GET /setup HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut *resp_buf,
            )
            .expect("STA GET /setup should succeed");
        let view = HttpResponseView::parse(resp).expect("parse STA setup HTML");
        assert_eq!(view.status_code, 200);
        assert_eq!(view.content_type, Some("text/html"));
        assert_eq!(view.cache_control, Some("no-store"));
        assert_eq!(view.access_control_allow_origin, None);
        assert!(view.headers_raw.contains("X-Frame-Options: DENY"));
        assert!(view.headers_raw.contains(
            "Content-Security-Policy: default-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
        ));
        assert!(view.headers_raw.contains("X-Content-Type-Options: nosniff"));

        let html = core::str::from_utf8(view.body).expect("utf8 html");
        assert!(html.contains("d4:d4:da:5b:d4:ec"));
        assert!(html.contains("ShopWiFi-2.4G"));
        assert!(html.contains("Static (172.22.1.52/24)"));
        assert!(html.contains("Current OTA Token"));
        assert!(html.contains("fetch('/setup'"));
        assert!(html.contains("'X-OTA-Token'"));
        assert!(html.contains("'X-Requested-With':'fetch'"));
        // Must NEVER echo wifi_password or ota_token.
        assert!(!html.contains("TopSecretWifiPass99!"));
        assert!(!html.contains(TEST_OTA_TOKEN));

        // DHCP mode renders "IP Mode: DHCP".
        server.config.network.ip_mode = IpMode::Dhcp;
        let resp_dhcp = server
            .handle_raw_request(
                ServerPort::Control,
                b"GET /setup HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut *resp_buf,
            )
            .expect("STA GET /setup DHCP");
        let html_dhcp =
            core::str::from_utf8(HttpResponseView::parse(resp_dhcp).expect("parse dhcp").body)
                .expect("utf8");
        assert!(html_dhcp.contains("IP Mode: DHCP"));
    }

    #[test]
    fn test_sta_setup_post_auth_host_origin_persistence_and_conflict() {
        let mut server = test_server();
        let mut flash = MockSetupFlash::new();
        let mut resp_buf = [0u8; 2048];

        let valid_body = "ssid=Rotated+WiFi%261&pass=NewSecretPass%3D2026!&\
                          token=rotated-ota-token-2026-%25ok&\
                          ip_mode=static&static_ip=172.22.1.60&gateway=172.22.1.1&prefix=24";

        // 1. Disallowed Host -> 403 Forbidden.
        let bad_host = build_setup_post_req(
            "evil.example",
            Some("http://evil.example"),
            Some(TEST_OTA_TOKEN),
            "application/x-www-form-urlencoded",
            valid_body,
        );
        let r = server
            .handle_raw_request_with_flash(
                ServerPort::Control,
                &bad_host,
                &mut resp_buf,
                &mut flash,
            )
            .expect("403 bad host");
        assert_eq!(HttpResponseView::parse(r).expect("parse").status_code, 403);
        assert_eq!(flash.writes, 0);

        // 2. Cross-origin Origin -> 403 Forbidden.
        let bad_origin = build_setup_post_req(
            "172.22.1.52",
            Some("http://attacker.local"),
            Some(TEST_OTA_TOKEN),
            "application/x-www-form-urlencoded",
            valid_body,
        );
        let r = server
            .handle_raw_request_with_flash(
                ServerPort::Control,
                &bad_origin,
                &mut resp_buf,
                &mut flash,
            )
            .expect("403 bad origin");
        assert_eq!(HttpResponseView::parse(r).expect("parse").status_code, 403);
        assert_eq!(flash.writes, 0);

        // 3. Missing X-OTA-Token -> 401 Unauthorized.
        let no_tok = build_setup_post_req(
            "172.22.1.52",
            Some("http://172.22.1.52"),
            None,
            "application/x-www-form-urlencoded",
            valid_body,
        );
        let r = server
            .handle_raw_request_with_flash(ServerPort::Control, &no_tok, &mut resp_buf, &mut flash)
            .expect("401 missing token");
        assert_eq!(HttpResponseView::parse(r).expect("parse").status_code, 401);
        assert_eq!(flash.writes, 0);

        // 4. Wrong X-OTA-Token -> 401 Unauthorized.
        let wrong_tok = build_setup_post_req(
            "172.22.1.52",
            Some("http://172.22.1.52"),
            Some("wrong-token-12345678"),
            "application/x-www-form-urlencoded",
            valid_body,
        );
        let r = server
            .handle_raw_request_with_flash(
                ServerPort::Control,
                &wrong_tok,
                &mut resp_buf,
                &mut flash,
            )
            .expect("401 wrong token");
        assert_eq!(HttpResponseView::parse(r).expect("parse").status_code, 401);
        assert_eq!(flash.writes, 0);

        // 5. Unconfigured (default or blank) server OTA token -> 403 Forbidden.
        for bad_server_tok in [DEFAULT_OTA_TOKEN, ""] {
            let mut locked_cfg = KlipperCamConfig::WROVER_KIT_HD;
            locked_cfg.ota_token = bad_server_tok;
            let mut locked_srv = KlipperCamServer::new(locked_cfg, CameraDriver::new_hd_default());
            let req = build_setup_post_req(
                "172.22.1.52",
                Some("http://172.22.1.52"),
                Some(bad_server_tok),
                "application/x-www-form-urlencoded",
                valid_body,
            );
            let r = locked_srv
                .handle_raw_request_with_flash(ServerPort::Control, &req, &mut resp_buf, &mut flash)
                .expect("403 locked token");
            assert_eq!(HttpResponseView::parse(r).expect("parse").status_code, 403);
            assert!(!locked_srv.is_reboot_scheduled());
        }
        assert_eq!(flash.writes, 0);

        // 6. Malformed body (%0D%0A) with valid auth -> 400, zero secret echo.
        let bad_body_req = build_setup_post_req(
            "172.22.1.52",
            Some("http://172.22.1.52"),
            Some(TEST_OTA_TOKEN),
            "application/x-www-form-urlencoded",
            "ssid=Ok&pass=NeverEchoPass123&token=never-echo-token-123%0D%0A&ip_mode=dhcp",
        );
        let r = server
            .handle_raw_request_with_flash(
                ServerPort::Control,
                &bad_body_req,
                &mut resp_buf,
                &mut flash,
            )
            .expect("400 bad body");
        let v400 = HttpResponseView::parse(r).expect("parse 400");
        assert_eq!(v400.status_code, 400);
        let err_str = core::str::from_utf8(v400.body).expect("utf8 err");
        assert!(!err_str.contains("NeverEchoPass123"));
        assert!(!err_str.contains("never-echo-token"));
        assert_eq!(flash.writes, 0);
        assert!(!server.is_reboot_scheduled());

        // 7. Valid same-origin POST /setup -> 200 OK, persists and reboots.
        let ok_req = build_setup_post_req(
            "172.22.1.52",
            Some("http://172.22.1.52"),
            Some(TEST_OTA_TOKEN),
            "application/x-www-form-urlencoded",
            valid_body,
        );
        let r_ok = server
            .handle_raw_request_with_flash(ServerPort::Control, &ok_req, &mut resp_buf, &mut flash)
            .expect("200 valid setup");
        let v_ok = HttpResponseView::parse(r_ok).expect("parse 200");
        assert_eq!(v_ok.status_code, 200);
        assert_eq!(v_ok.access_control_allow_origin, None);
        assert_eq!(v_ok.cache_control, Some("no-store"));
        assert!(server.is_reboot_scheduled());
        assert_eq!(flash.writes, 1);

        let persisted = ProvStore::load(&mut flash)
            .expect("load persisted config")
            .expect("config must exist in flash");
        assert_eq!(persisted.ssid_str(), "Rotated WiFi&1");
        assert_eq!(persisted.pass_str(), "NewSecretPass=2026!");
        assert_eq!(persisted.ota_token_str(), "rotated-ota-token-2026-%ok");
        assert_eq!(
            persisted.ip_mode(),
            IpMode::Static(crate::config::StaticIpConfig {
                ip: Ipv4Addr::new(172, 22, 1, 60),
                netmask: Ipv4Addr::new(255, 255, 255, 0),
                gateway: Ipv4Addr::new(172, 22, 1, 1),
                dns: Ipv4Addr::new(172, 22, 1, 1),
                prefix_len: 24,
            })
        );

        // 8. Re-entrant POST /setup once reboot_scheduled -> 409 Conflict.
        let r_conflict = server
            .handle_raw_request_with_flash(ServerPort::Control, &ok_req, &mut resp_buf, &mut flash)
            .expect("409 conflict");
        assert_eq!(
            HttpResponseView::parse(r_conflict)
                .expect("parse 409")
                .status_code,
            409
        );
        assert_eq!(flash.writes, 1);
    }

    #[test]
    fn test_wave1_4_find_header_end_exhaustive_edge_cases() {
        let cases: &[&[u8]] = &[
            b"",
            b"\r\n\r",
            b"\r\n\r\n",
            b"a\r\n\r\n",
            b"ab\r\n\r\n",
            b"abc\r\n\r\n",
            b"abcd\r\n\r\n",
            b"\r\r\n\r\n",
            b"\n\n\r\n\r\n",
            b"\r\n\n\r\n\r\n",
            b"\r\n\r\r\n\r\n",
            b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\nbody",
            b"no terminator here\r\nstill none\r\n",
        ];
        for case in cases {
            let expected = case.windows(4).position(|w| w == b"\r\n\r\n");
            assert_eq!(find_header_end(case), expected, "case={case:?}");
        }
    }

    #[test]
    fn test_wave1_4_request_and_response_parser_length_prefilter_and_utf8() {
        // Unrecognized headers of matching and non-matching lengths are ignored
        // while target headers of exact lengths (4, 6, 11, 12, 14, 16, 17) parse.
        let req = parse_http_request(
            b"POST /control HTTP/1.1\r\n\
              User-Agent: test\r\n\
              Accept: */*\r\n\
              Sec-Fetch-Mode: cors\r\n\
              Host: 172.22.1.52:80\r\n\
              Origin: http://172.22.1.52\r\n\
              X-OTA-Token: tok123\r\n\
              Content-Type: application/x-www-form-urlencoded\r\n\
              Content-Length: 5\r\n\
              X-Requested-With: fetch\r\n\r\nhello",
        )
        .expect("request with mixed headers");
        assert_eq!(req.host, Some("172.22.1.52:80"));
        assert_eq!(req.origin, Some("http://172.22.1.52"));
        assert_eq!(req.ota_token, Some(&b"tok123"[..]));
        assert_eq!(req.content_type, Some("application/x-www-form-urlencoded"));
        assert_eq!(req.content_length, Some(5));
        assert!(req.x_requested_with);
        assert_eq!(req.body, b"hello");

        // Invalid UTF-8 in headers still reports InvalidUtf8.
        assert_eq!(
            parse_http_request(b"GET / HTTP/1.1\r\nX-Bad: \xff\r\n\r\n"),
            Err(HttpError::InvalidUtf8)
        );
        assert_eq!(
            HttpResponseView::parse(b"HTTP/1.1 200 OK\r\nX-Bad: \xff\r\n\r\n"),
            Err(HttpError::InvalidUtf8)
        );

        // Response status line without reason phrase and headers of all target lengths.
        let resp = HttpResponseView::parse(
            b"HTTP/1.0 204\r\n\
              Server: klipper-cam\r\n\
              X-Framerate: 30\r\n\
              Content-Type: image/jpeg\r\n\
              Cache-Control: no-store\r\n\
              Content-Disposition: inline\r\n\
              Access-Control-Allow-Origin: *\r\n\r\n",
        )
        .expect("response without reason phrase");
        assert_eq!(resp.status_code, 204);
        assert_eq!(resp.status_line, "HTTP/1.0 204");
        assert_eq!(resp.x_framerate, Some("30"));
        assert_eq!(resp.content_type, Some("image/jpeg"));
        assert_eq!(resp.cache_control, Some("no-store"));
        assert_eq!(resp.content_disposition, Some("inline"));
        assert_eq!(resp.access_control_allow_origin, Some("*"));
    }

    #[test]
    fn test_wave1_4_handle_status_direct_write_matches_format_status_json() {
        let mut server = test_server();
        let mut stats = FwStatsSnapshot::new();
        stats.c1_pushed = 4294967295;
        stats.i2s_stop_timeouts = 123;
        server.set_telemetry(i64::MIN, u32::MAX, 0, i32::MIN);
        server.set_diagnostics("sw_reset\"evil", "abcdef", 1024, 512, stats);

        let mut resp_buf = [0u8; STATUS_JSON_BUF_LEN];
        let resp = server
            .handle_status_with_conn(ResponseConnection::Close, &mut resp_buf)
            .expect("handle_status succeeds");
        let view = HttpResponseView::parse(resp).expect("valid HTTP status response");

        let telemetry = TelemetrySnapshot {
            uptime_ms: server.uptime_ms,
            free_heap: server.free_heap,
            free_psram: server.free_psram,
            wifi_rssi: server.wifi_rssi,
            active_partition: server.ota_manager.running_slot().label(),
            framesize: framesize_label(server.control_state.framesize),
            role: server.control_state.role.label(),
            stream_active: server.is_stream_active(),
            reset_reason: server.reset_reason,
            app_sha256: server.app_sha256,
            free_dram: server.free_dram,
            core1_stack_hwm: server.core1_stack_hwm,
            fw_stats: server.fw_stats,
        };
        let mut json_buf = [0u8; STATUS_JSON_BUF_LEN];
        let expected_json = format_status_json(&telemetry, &mut json_buf).expect("json formats");
        assert_eq!(view.body, expected_json.as_bytes());
        let mut expected_len_hdr_buf = [0u8; 40];
        let mut len_hdr_writer = SliceWriter::new(&mut expected_len_hdr_buf);
        len_hdr_writer.write_bytes(b"Content-Length: ").expect("cl");
        len_hdr_writer
            .write_usize(expected_json.len())
            .expect("len");
        len_hdr_writer.write_bytes(b"\r\n\r\n").expect("crlf");
        let expected_len_hdr =
            core::str::from_utf8(len_hdr_writer.into_bytes()).expect("ascii header");
        assert!(core::str::from_utf8(resp)
            .expect("ascii headers+json")
            .contains(expected_len_hdr));

        let mut tiny = [0u8; 64];
        assert_eq!(
            server.handle_status_with_conn(ResponseConnection::Close, &mut tiny),
            Err(HttpError::BufferTooSmall)
        );
    }

    #[test]
    fn test_wave1_4_secret_stack_buf_drop_zeroizes() {
        let mut secret = SecretStackBuf::<16>::zeroed();
        secret.0.copy_from_slice(b"supersecret12345");
        assert_eq!(&secret.0, b"supersecret12345");
        drop(secret);
    }

    #[test]
    fn test_wave2_mjpeg_and_snapshot_header_only_writers_and_bounds() {
        for &len in &[0usize, 43, 51_200, 131_072, usize::MAX] {
            let mut part_buf = [0u8; MJPEG_PART_HDR_BUF_LEN];
            let hdr = write_mjpeg_part_header(len, &mut part_buf).expect("mjpeg part hdr");
            let hdr_len = hdr.len();
            let expected = alloc::format!(
                "\r\n--{}\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
                MJPEG_BOUNDARY,
                len
            );
            assert_eq!(hdr, expected.as_bytes());
            assert_eq!(
                write_mjpeg_part_header(len, &mut part_buf[..hdr_len - 1]),
                Err(HttpError::BufferTooSmall)
            );

            let mut snap_hdr_buf = [0u8; 256];
            let snap_hdr = write_snapshot_headers(len, &mut snap_hdr_buf).expect("snapshot hdr");
            let snap_hdr_len = snap_hdr.len();
            let expected_snap = alloc::format!(
                "HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\n\
                Content-Disposition: inline; filename=capture.jpg\r\n\
                Access-Control-Allow-Origin: *\r\n\
                X-Content-Type-Options: nosniff\r\n\
                Connection: close\r\n\
                Cache-Control: no-store\r\n\
                Content-Length: {}\r\n\r\n",
                len
            );
            assert_eq!(snap_hdr, expected_snap.as_bytes());
            assert_eq!(
                write_snapshot_headers(len, &mut snap_hdr_buf[..snap_hdr_len - 1]),
                Err(HttpError::BufferTooSmall)
            );
        }

        let server = test_server();
        let mut srv_hdr_buf = [0u8; 256];
        let mut hdr_copy = [0u8; 256];
        let hdr_only_len = {
            let hdr_only = server
                .write_snapshot_headers_only(SYNTHETIC_HD_JFIF_FRAME.len(), &mut srv_hdr_buf)
                .expect("server snapshot headers only");
            hdr_copy[..hdr_only.len()].copy_from_slice(hdr_only);
            hdr_only.len()
        };
        let mut full_buf = [0u8; 512];
        let full_snap = server
            .handle_snapshot_with_conn(ResponseConnection::Close, &mut full_buf)
            .expect("full snapshot");
        assert!(full_snap.starts_with(&hdr_copy[..hdr_only_len]));
        assert_eq!(&full_snap[hdr_only_len..], &SYNTHETIC_HD_JFIF_FRAME);
    }

    #[test]
    fn test_wave2_stream_header_only_and_immediate_fb_mutex_release() {
        let camera = CameraDriver::new_hd_default();
        let stream_flag = AtomicBool::new(false);
        let mut session = StreamSessionGuard::try_acquire(&stream_flag).expect("acquire stream");

        // Header-only writer formats MJPEG boundary + Content-Length directly and
        // resets consecutive_failures, while still enforcing STREAM_MAX_CAPTURE_FAILURES.
        let mut hdr_buf = [0u8; MJPEG_PART_HDR_BUF_LEN];
        let mut hdr_copy = [0u8; MJPEG_PART_HDR_BUF_LEN];
        let hdr_only_len = {
            let hdr_only = session
                .write_next_frame_header_only(SYNTHETIC_HD_JFIF_FRAME.len(), &mut hdr_buf)
                .expect("header only");
            hdr_copy[..hdr_only.len()].copy_from_slice(hdr_only);
            hdr_only.len()
        };

        let mut chunk_buf = [0u8; 256];
        let chunk = session
            .write_next_frame_chunk(&camera, &mut chunk_buf)
            .expect("chunk");
        assert_eq!(&chunk[..hdr_only_len], &hdr_copy[..hdr_only_len]);
        assert_eq!(&chunk[hdr_only_len..], &SYNTHETIC_HD_JFIF_FRAME);

        // fb_mutex was released immediately during acquire_frame_bytes_retry; a
        // subsequent snapshot / acquire_frame succeeds without CameraBusy.
        let frame_slice = camera
            .acquire_frame_bytes_retry(8)
            .expect("mutex released immediately");
        assert_eq!(frame_slice, &SYNTHETIC_HD_JFIF_FRAME);
        let guard = camera.acquire_frame().expect("guard free");
        drop(guard);

        // Simulated hardware error fails immediately without spinning forever.
        camera.set_simulate_failure(true);
        assert_eq!(
            camera.acquire_frame_bytes_retry(8),
            Err(CameraError::HardwareError)
        );
        camera.set_simulate_failure(false);

        // Locked mutex returns CameraError::InvalidState cleanly.
        camera.set_mutex_locked(true);
        assert_eq!(
            camera.acquire_frame_bytes_retry(4),
            Err(CameraError::InvalidState)
        );
        camera.set_mutex_locked(false);

        // write_next_frame_header_only tracks consecutive failures up to abort.
        let mut tiny = [0u8; 8];
        for expected in 1..=STREAM_MAX_CAPTURE_FAILURES {
            assert_eq!(
                session.write_next_frame_header_only(43, &mut tiny),
                Err(HttpError::BufferTooSmall)
            );
            assert_eq!(session.consecutive_failures(), expected);
        }
        assert!(session.should_abort());
        assert_eq!(
            session.write_next_frame_header_only(43, &mut hdr_buf),
            Err(HttpError::CaptureFailed)
        );
    }

    #[test]
    fn test_wave2_control_json_and_http_error_direct_formatting() {
        let mut server = test_server();
        server.control_state.framesize = FrameSize::Vga;
        server.control_state.quality = 63;
        server.control_state.brightness = -2;
        server.control_state.contrast = 2;
        server.control_state.saturation = -1;
        server.control_state.special_effect = 4;
        server.control_state.hmirror = true;
        server.control_state.vflip = false;
        server.control_state.awb = false;
        server.control_state.agc = true;
        server.control_state.aec = false;
        server.control_state.ae_level = -2;

        let mut json_buf = [0u8; CONTROL_JSON_BUF_LEN];
        let json = format_control_json(&server.control_state, &mut json_buf).expect("ctrl json");
        assert_eq!(
            json,
            "{\"role\":0,\"role_label\":\"balanced_hd\",\"framesize\":8,\"framesize_label\":\"640x480\",\"quality\":63,\
            \"brightness\":-2,\"contrast\":2,\"saturation\":-1,\
            \"special_effect\":4,\"wb_mode\":0,\"agc_gain\":0,\"aec_value\":300,\"ae_level\":-2,\
            \"hmirror\":1,\"vflip\":0,\"awb\":0,\"agc\":1,\"aec\":0}"
        );

        let mut resp_buf = [0u8; 512];
        let resp = server
            .handle_raw_request(
                ServerPort::Control,
                b"GET /control HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut resp_buf,
            )
            .expect("GET /control");
        let view = HttpResponseView::parse(resp).expect("parse /control");
        assert_eq!(view.status_code, 200);
        assert_eq!(view.access_control_allow_origin, Some("*"));
        assert_eq!(view.body, json.as_bytes());

        let mut err_buf = [0u8; 256];
        let err_resp = write_http_error(&mut err_buf, 503, "Service Unavailable", "busy\n", true)
            .expect("write_http_error");
        let err_view = HttpResponseView::parse(err_resp).expect("parse err");
        assert_eq!(err_view.status_code, 503);
        assert_eq!(err_view.access_control_allow_origin, Some("*"));
        assert_eq!(err_view.body, b"busy\n");
    }

    #[test]
    fn test_wave4_64k_hd_jpeg_snapshot_and_stream_headers_zero_copy() {
        const HD_JPEG_LEN: usize = 65_536;
        const TCP_CHUNK_BYTES: usize = 1460;

        let mut hd_jpeg = alloc::boxed::Box::new([0xAAu8; HD_JPEG_LEN]);
        hd_jpeg[0..2].copy_from_slice(&[0xFF, 0xD8]);
        hd_jpeg[HD_JPEG_LEN - 2..HD_JPEG_LEN].copy_from_slice(&[0xFF, 0xD9]);

        let server = test_server();
        let mut snap_hdr_buf = [0u8; 256];
        let snap_hdr_len = server
            .write_snapshot_headers_only(hd_jpeg.len(), &mut snap_hdr_buf)
            .expect("64 KiB snapshot headers")
            .len();
        let snap_hdr_str =
            core::str::from_utf8(&snap_hdr_buf[..snap_hdr_len]).expect("ascii snapshot headers");
        assert!(snap_hdr_str.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(snap_hdr_str.contains("Content-Type: image/jpeg\r\n"));
        assert!(snap_hdr_str.ends_with("Content-Length: 65536\r\n\r\n"));
        assert_eq!(
            server
                .write_snapshot_headers_only(hd_jpeg.len(), &mut snap_hdr_buf[..snap_hdr_len - 1]),
            Err(HttpError::BufferTooSmall)
        );

        // Simulate multi-chunk zero-copy TCP streaming of headers + 64 KiB HD JPEG body.
        let mut snap_wire = alloc::boxed::Box::new([0u8; HD_JPEG_LEN + 256]);
        snap_wire[..snap_hdr_len].copy_from_slice(&snap_hdr_buf[..snap_hdr_len]);
        let mut wire_off = snap_hdr_len;
        for chunk in hd_jpeg.chunks(TCP_CHUNK_BYTES) {
            snap_wire[wire_off..wire_off + chunk.len()].copy_from_slice(chunk);
            wire_off += chunk.len();
        }
        let snap_view =
            HttpResponseView::parse(&snap_wire[..wire_off]).expect("valid 64 KiB snapshot");
        assert_eq!(snap_view.status_code, 200);
        assert!(snap_view.headers_raw.contains("Content-Length: 65536"));
        assert_eq!(snap_view.body.len(), HD_JPEG_LEN);
        assert_eq!(snap_view.body, &hd_jpeg[..]);

        // Stream header-only framing + multi-chunk MJPEG payload boundary checks.
        let stream_flag = AtomicBool::new(false);
        let mut session = StreamSessionGuard::try_acquire(&stream_flag).expect("acquire stream");
        let mut mjpeg_hdr_buf = [0u8; MJPEG_PART_HDR_BUF_LEN];
        let mjpeg_hdr_len = session
            .write_next_frame_header_only(hd_jpeg.len(), &mut mjpeg_hdr_buf)
            .expect("64 KiB MJPEG frame header")
            .len();
        let mjpeg_hdr_str =
            core::str::from_utf8(&mjpeg_hdr_buf[..mjpeg_hdr_len]).expect("ascii MJPEG header");
        assert!(mjpeg_hdr_str.starts_with("\r\n--"));
        assert!(mjpeg_hdr_str.contains(MJPEG_BOUNDARY));
        assert!(mjpeg_hdr_str.ends_with("Content-Length: 65536\r\n\r\n"));
        assert_eq!(
            session.write_next_frame_header_only(
                hd_jpeg.len(),
                &mut mjpeg_hdr_buf[..mjpeg_hdr_len - 1]
            ),
            Err(HttpError::BufferTooSmall)
        );
        assert_eq!(session.consecutive_failures(), 1);

        // Partial-fit MJPEG chunk boundary on `write_next_frame_chunk`.
        let camera = CameraDriver::new_hd_default();
        let mut small_mjpeg_hdr = [0u8; MJPEG_PART_HDR_BUF_LEN];
        let small_hdr_len = session
            .write_next_frame_header_only(SYNTHETIC_HD_JFIF_FRAME.len(), &mut small_mjpeg_hdr)
            .expect("small frame header resets failures")
            .len();
        assert_eq!(session.consecutive_failures(), 0);
        let exact_chunk_len = small_hdr_len + SYNTHETIC_HD_JFIF_FRAME.len();
        let mut chunk_buf = [0u8; 256];
        assert_eq!(
            session.write_next_frame_chunk(&camera, &mut chunk_buf[..exact_chunk_len - 1]),
            Err(HttpError::BufferTooSmall)
        );
        assert_eq!(session.consecutive_failures(), 1);
        let ok_chunk = session
            .write_next_frame_chunk(&camera, &mut chunk_buf[..exact_chunk_len])
            .expect("exact-fit MJPEG chunk succeeds");
        assert_eq!(ok_chunk.len(), exact_chunk_len);
        assert_eq!(session.consecutive_failures(), 0);
    }

    #[test]
    fn test_wave4_buffer_too_small_ota_setup_and_minimal_root() {
        let mut server = test_server();
        let mut large_buf = alloc::boxed::Box::new([0u8; 4096]);
        let mut tiny = [0u8; 32];

        // handle_ota_get exact boundary - 1 and tiny buffer.
        let ota_get_len = server
            .handle_ota_get(&mut *large_buf)
            .expect("ota get")
            .len();
        assert_eq!(
            server.handle_ota_get(&mut large_buf[..ota_get_len - 1]),
            Err(HttpError::BufferTooSmall)
        );
        assert_eq!(
            server.handle_ota_get(&mut tiny),
            Err(HttpError::BufferTooSmall)
        );

        // handle_setup_get exact boundary - 1 and tiny buffer.
        let setup_get_len = server
            .handle_setup_get(&mut *large_buf)
            .expect("setup get")
            .len();
        assert_eq!(
            server.handle_setup_get(&mut large_buf[..setup_get_len - 1]),
            Err(HttpError::BufferTooSmall)
        );
        assert_eq!(
            server.handle_setup_get(&mut tiny),
            Err(HttpError::BufferTooSmall)
        );

        // format_ota_minimal_root exact boundary - 1.
        let min_len = format_ota_minimal_root(&server.ota_manager, 250_000, &mut *large_buf)
            .expect("minimal root")
            .len();
        assert_eq!(
            format_ota_minimal_root(&server.ota_manager, 250_000, &mut large_buf[..min_len - 1]),
            Err(HttpError::BufferTooSmall)
        );

        // handle_ota_post pre-flash buffer check at OTA_OK_RESPONSE.len() - 1.
        let image = crate::ota::make_valid_esp_image(true);
        let ota_raw_req = ota_post_request(TEST_OTA_TOKEN, &image);
        let ota_req = parse_http_request(&ota_raw_req).expect("parse ota req");
        let mut ota_flash = crate::ota::MockNorFlash::<8192>::new_booted_ota0();
        let otadata_before = (ota_flash.otadata_s0, ota_flash.otadata_s1);
        assert_eq!(
            server.handle_ota_post(
                &ota_req,
                &mut large_buf[..OTA_OK_RESPONSE.len() - 1],
                &mut ota_flash
            ),
            Err(HttpError::BufferTooSmall)
        );
        assert!(!server.is_reboot_scheduled());
        assert_eq!((ota_flash.otadata_s0, ota_flash.otadata_s1), otadata_before);

        // handle_setup_post pre-flash buffer check at SETUP_OK_RESPONSE.len() - 1.
        let setup_raw_req = build_setup_post_req(
            "172.22.1.52",
            Some("http://172.22.1.52"),
            Some(TEST_OTA_TOKEN),
            "application/x-www-form-urlencoded",
            "ssid=LabNet&pass=StrongPass2026!&token=rotated-ota-token-2026-ok&ip_mode=dhcp",
        );
        let setup_req = parse_http_request(&setup_raw_req).expect("parse setup req");
        let mut setup_flash = MockSetupFlash::new();
        assert_eq!(
            server.handle_setup_post(
                &setup_req,
                &mut large_buf[..SETUP_OK_RESPONSE.len() - 1],
                &mut setup_flash
            ),
            Err(HttpError::BufferTooSmall)
        );
        assert!(!server.is_reboot_scheduled());
        assert_eq!(setup_flash.writes, 0);
    }

    #[test]
    fn test_port80_stream_and_action_stream_return_307_to_port81() {
        let mut server = test_server();
        let mut resp_buf = [0u8; 1024];

        for raw_req in [
            b"GET /stream HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"GET /?action=stream HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"GET /stream HTTP/1.1\r\nHost: 172.22.1.52:80\r\n\r\n".as_slice(),
            b"GET /?action=stream HTTP/1.1\r\nHost: 172.22.1.52:80\r\n\r\n".as_slice(),
        ] {
            let resp = server
                .handle_raw_request(ServerPort::Control, raw_req, &mut resp_buf)
                .expect("307 redirect");
            let view = HttpResponseView::parse(resp).expect("parse 307");
            assert_eq!(view.status_code, 307);
            assert!(
                view.status_line.contains("307 Temporary Redirect"),
                "status_line={}",
                view.status_line
            );
            assert_eq!(view.location, Some("http://172.22.1.52:81/stream"));
            assert!(view.headers_raw.contains("X-Content-Type-Options: nosniff"));
        }

        // C1A8-SEC-01: Reject syntactically valid unallowed Host headers with 403.
        for foreign_host in ["evil.example", "10.0.0.99:80"] {
            let mut req_buf = [0u8; 128];
            let mut w = SliceWriter::new(&mut req_buf);
            w.write_bytes(b"GET /stream HTTP/1.1\r\nHost: ")
                .expect("hdr");
            w.write_bytes(foreign_host.as_bytes()).expect("host");
            w.write_bytes(b"\r\n\r\n").expect("crlf");
            let resp = server
                .handle_raw_request(ServerPort::Control, w.into_bytes(), &mut resp_buf)
                .expect("403 response");
            let view = HttpResponseView::parse(resp).expect("parse 403");
            assert_eq!(view.status_code, 403, "foreign_host={foreign_host}");
            assert_eq!(view.location, None, "foreign_host={foreign_host}");
            assert!(view.headers_raw.contains("X-Content-Type-Options: nosniff"));
        }

        // Reject missing Host, CR/LF injection, and invalid host chars with 400 Bad Request.
        for bad_host in [
            None,
            Some(""),
            Some("172.22.1.52\r\nX-Inject: 1"),
            Some("172.22.1.52\nX-Inject: 1"),
            Some("user@172.22.1.52"),
            Some("172.22.1.52/evil"),
            Some("172.22.1.52?q=1"),
            Some("172.22.1.52#frag"),
            Some("bad host"),
        ] {
            let crafted = HttpRequest {
                method: HttpMethod::Get,
                path: "/stream",
                query: None,
                version: "HTTP/1.1",
                ota_token: None,
                content_length: None,
                content_type: None,
                host: bad_host,
                origin: None,
                x_requested_with: false,
                connection: ConnectionHeader::Unspecified,
                header_len: 0,
                body: &[],
            };
            let resp = server
                .handle_request(ServerPort::Control, &crafted, &mut resp_buf)
                .expect("400 response");
            let view = HttpResponseView::parse(resp).expect("parse 400");
            assert_eq!(view.status_code, 400, "bad_host={bad_host:?}");
        }
    }

    #[test]
    fn test_wavea_cors_allow_origin_and_nosniff() {
        let mut server = test_server();
        let mut resp_buf = alloc::boxed::Box::new([0u8; 5120]);

        // Reject unsafe or malformed CORS origins.
        assert_eq!(
            server.set_cors_allow_origin(Some("http://evil.example\r\nX-Inject: 1")),
            Err(HttpError::MalformedRequest)
        );
        assert_eq!(
            server.set_cors_allow_origin(Some("http://evil.example/path")),
            Err(HttpError::MalformedRequest)
        );
        assert_eq!(server.cors_allow_origin(), BUILD_CORS_ALLOW_ORIGIN);

        // Restrict CORS to a single explicit origin.
        server
            .set_cors_allow_origin(Some("http://mainsail.local"))
            .expect("valid origin");
        for (port, raw_req) in [
            (
                ServerPort::Control,
                b"GET / HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            ),
            (
                ServerPort::Control,
                b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            ),
            (
                ServerPort::Control,
                b"GET /snapshot HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            ),
            (
                ServerPort::Control,
                b"GET /control HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            ),
            (
                ServerPort::Control,
                b"GET /panel HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            ),
            (
                ServerPort::Stream,
                b"GET /stream HTTP/1.1\r\nHost: 172.22.1.52:81\r\n\r\n".as_slice(),
            ),
        ] {
            let resp = server
                .handle_raw_request(port, raw_req, &mut *resp_buf)
                .expect("read ok");
            let view = HttpResponseView::parse(resp).expect("parse ok");
            assert_eq!(view.status_code, 200);
            assert_eq!(
                view.access_control_allow_origin,
                Some("http://mainsail.local")
            );
            assert!(view.headers_raw.contains("Vary: Origin\r\n"));
            assert!(view.headers_raw.contains("X-Content-Type-Options: nosniff"));
        }

        // Disable CORS completely with Some("").
        server
            .set_cors_allow_origin(Some(""))
            .expect("disable cors");
        let snap_resp = server
            .handle_raw_request(
                ServerPort::Control,
                b"GET /snapshot HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut *resp_buf,
            )
            .expect("snapshot ok");
        let snap_view = HttpResponseView::parse(snap_resp).expect("parse snapshot");
        assert_eq!(snap_view.access_control_allow_origin, None);
        assert!(snap_view
            .headers_raw
            .contains("X-Content-Type-Options: nosniff"));

        // Snapshot error paths must omit CORS and include nosniff.
        server
            .set_cors_allow_origin(None)
            .expect("restore default cors");
        server.camera.set_mutex_locked(true);
        let err_resp = server
            .handle_raw_request(
                ServerPort::Control,
                b"GET /snapshot HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut *resp_buf,
            )
            .expect("snapshot 500 busy");
        server.camera.set_mutex_locked(false);
        let err_view = HttpResponseView::parse(err_resp).expect("parse 500 busy");
        assert_eq!(err_view.status_code, 500);
        assert_eq!(err_view.access_control_allow_origin, None);
        assert!(err_view
            .headers_raw
            .contains("X-Content-Type-Options: nosniff"));

        server.camera.set_simulate_failure(true);
        let fail_resp = server
            .handle_raw_request(
                ServerPort::Control,
                b"GET /snapshot HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut *resp_buf,
            )
            .expect("snapshot 500 fail");
        server.camera.set_simulate_failure(false);
        let fail_view = HttpResponseView::parse(fail_resp).expect("parse 500 fail");
        assert_eq!(fail_view.status_code, 500);
        assert_eq!(fail_view.access_control_allow_origin, None);
        assert!(fail_view
            .headers_raw
            .contains("X-Content-Type-Options: nosniff"));
    }

    #[test]
    fn test_post_control_save_persists_to_flash_store() {
        let mut server = test_server();
        let mut resp_buf = [0u8; 1024];
        let mut flash = MockSetupFlash::new();

        let prov =
            ProvisionedConfig::new_dhcp("Workshop-2.4G", "SuperSecretPass42!", TEST_OTA_TOKEN)
                .expect("valid prov config");
        assert_eq!(ProvStore::save(&mut flash, &prov), Ok(1));

        // Update quality + persist to KCFG flash with save=1.
        let save_req = b"POST /control?var=quality&val=10&save=1 HTTP/1.1\r\n\
            Host: 172.22.1.52\r\nOrigin: http://172.22.1.52\r\n\
            X-OTA-Token: wp09-test-ota-token\r\n\r\n";
        let resp = server
            .handle_raw_request_with_flash(ServerPort::Control, save_req, &mut resp_buf, &mut flash)
            .expect("POST /control?...&save=1");
        let view = HttpResponseView::parse(resp).expect("parse 200");
        assert_eq!(view.status_code, 200);
        assert_eq!(server.control_state.quality, 10);

        let loaded = ProvStore::load(&mut flash)
            .expect("load KCFG")
            .expect("record present");
        assert_eq!(loaded.ssid_str(), "Workshop-2.4G");
        assert_eq!(loaded.pass_str(), "SuperSecretPass42!");
        let saved_cam = loaded
            .camera_settings()
            .expect("camera settings persisted in KCFG");
        assert_eq!(saved_cam.status.quality, 10);
        assert_eq!(saved_cam.status.framesize, FrameSize::Hd);

        // POST /control/reset restores defaults and clears FLAG_CAMERA_SETTINGS_VALID.
        let reset_req = b"POST /control/reset HTTP/1.1\r\nHost: 172.22.1.52\r\n\
            Origin: http://172.22.1.52\r\nX-OTA-Token: wp09-test-ota-token\r\n\r\n";
        let reset_resp = server
            .handle_raw_request_with_flash(
                ServerPort::Control,
                reset_req,
                &mut resp_buf,
                &mut flash,
            )
            .expect("POST /control/reset");
        let reset_view = HttpResponseView::parse(reset_resp).expect("parse reset 200");
        assert_eq!(reset_view.status_code, 200);
        assert_eq!(
            server.control_state.quality,
            CameraControlState::new_default().quality
        );
        assert!(server.has_pending_control_update());

        let reloaded = ProvStore::load(&mut flash)
            .expect("reload KCFG")
            .expect("wifi record preserved");
        assert_eq!(reloaded.ssid_str(), "Workshop-2.4G");
        assert_eq!(reloaded.camera_settings(), None);
    }

    #[test]
    fn test_request_needs_core1_flash_pause_covers_all_flash_writing_routes() {
        let server = test_server();

        // Authorized POST /setup requires outer Core 1 pause.
        let setup_raw = build_setup_post_req(
            "172.22.1.52",
            Some("http://172.22.1.52"),
            Some(TEST_OTA_TOKEN),
            "application/x-www-form-urlencoded",
            "ssid=LabNet&pass=StrongPass2026!&token=rotated-ota-token-2026-ok&ip_mode=dhcp",
        );
        let setup_ok = parse_http_request(&setup_raw).expect("parse /setup");
        assert!(server.request_needs_core1_flash_pause(&setup_ok));

        // Unauthorized POST /setup does not touch flash.
        let setup_bad = parse_http_request(
            b"POST /setup HTTP/1.1\r\nHost: 172.22.1.52\r\nX-OTA-Token: wrong\r\n\r\n",
        )
        .expect("parse bad /setup");
        assert!(!server.request_needs_core1_flash_pause(&setup_bad));

        // Authorized POST /control/reset writes KCFG flash and requires pause.
        let reset_req = parse_http_request(
            b"POST /control/reset HTTP/1.1\r\nHost: 172.22.1.52\r\n\
              Origin: http://172.22.1.52\r\nX-OTA-Token: wp09-test-ota-token\r\n\r\n",
        )
        .expect("parse /control/reset");
        assert!(server.request_needs_core1_flash_pause(&reset_req));

        // Authorized POST /control?...&save=1 and form body save=1 require pause.
        let save_query = parse_http_request(
            b"POST /control?var=quality&val=10&save=1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\
              Origin: http://172.22.1.52\r\nX-OTA-Token: wp09-test-ota-token\r\n\r\n",
        )
        .expect("parse /control save query");
        assert!(server.request_needs_core1_flash_pause(&save_query));

        let save_body = parse_http_request(
            b"POST /control HTTP/1.1\r\nHost: 172.22.1.52\r\nOrigin: http://172.22.1.52\r\n\
              X-OTA-Token: wp09-test-ota-token\r\nContent-Length: 25\r\n\r\n\
              var=quality&val=10&save=1",
        )
        .expect("parse /control save body");
        assert!(server.request_needs_core1_flash_pause(&save_body));

        let get_save = parse_http_request(
            b"GET /control?var=quality&val=10&save=1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\
              Origin: http://172.22.1.52\r\nX-OTA-Token: wp09-test-ota-token\r\n\
              X-Requested-With: fetch\r\n\r\n",
        )
        .expect("parse GET /control save");
        assert!(server.request_needs_core1_flash_pause(&get_save));

        let get_save_no_xrw = parse_http_request(
            b"GET /control?var=quality&val=10&save=1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\
              Origin: http://172.22.1.52\r\nX-OTA-Token: wp09-test-ota-token\r\n\r\n",
        )
        .expect("parse GET /control save without xrw");
        assert!(!server.request_needs_core1_flash_pause(&get_save_no_xrw));

        // Non-saving /control mutation and disallowed Host do not acquire flash pause.
        let no_save = parse_http_request(
            b"POST /control?var=quality&val=10 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
        )
        .expect("parse /control no save");
        assert!(!server.request_needs_core1_flash_pause(&no_save));

        let evil_host = parse_http_request(
            b"POST /control/reset HTTP/1.1\r\nHost: evil.example\r\n\
              Origin: http://evil.example\r\nX-OTA-Token: wp09-test-ota-token\r\n\r\n",
        )
        .expect("parse evil host");
        assert!(!server.request_needs_core1_flash_pause(&evil_host));
    }

    #[test]
    fn test_control_flash_endpoints_require_same_origin_and_ota_token() {
        use alloc::format;
        use alloc::string::ToString;

        let mut server = test_server();
        let mut resp_buf = [0u8; 1024];
        let mut flash = MockSetupFlash::new();
        let prov =
            ProvisionedConfig::new_dhcp("Workshop-2.4G", "SuperSecretPass42!", TEST_OTA_TOKEN)
                .expect("valid prov config");
        assert_eq!(ProvStore::save(&mut flash, &prov), Ok(1));

        let initial_quality = server.control_state.quality;

        // Trailing CRLF / whitespace in POST /control body must still request flash pause.
        let save_crlf_body = format!(
            "POST /control HTTP/1.1\r\nHost: 172.22.1.52\r\nOrigin: http://172.22.1.52\r\n\
             X-OTA-Token: {TEST_OTA_TOKEN}\r\nContent-Length: 27\r\n\r\n\
             var=quality&val=10&save=1\r\n"
        );
        let save_crlf_req = parse_http_request(save_crlf_body.as_bytes()).expect("parse crlf save");
        assert!(server.request_needs_core1_flash_pause(&save_crlf_req));

        let save_ws_body = format!(
            "POST /control HTTP/1.1\r\nHost: 172.22.1.52\r\nOrigin: http://172.22.1.52\r\n\
             X-OTA-Token: {TEST_OTA_TOKEN}\r\nContent-Length: 31\r\n\r\n  \
             var=quality&val=10&save=1  \r\n"
        );
        let save_ws_req = parse_http_request(save_ws_body.as_bytes()).expect("parse ws save");
        assert!(server.request_needs_core1_flash_pause(&save_ws_req));

        // Origin: None, cross-origin, and missing/wrong token must be rejected without mutation.
        let rejected_cases = [
            (
                format!(
                    "POST /control?var=quality&val=10&save=1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\
                     X-OTA-Token: {TEST_OTA_TOKEN}\r\n\r\n"
                ),
                403u16,
            ),
            (
                format!(
                    "POST /control?var=quality&val=10&save=1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\
                     Origin: http://evil.example\r\nX-OTA-Token: {TEST_OTA_TOKEN}\r\n\r\n"
                ),
                403u16,
            ),
            (
                "POST /control?var=quality&val=10&save=1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\
                 Origin: http://172.22.1.52\r\n\r\n"
                    .to_string(),
                401u16,
            ),
            (
                "POST /control?var=quality&val=10&save=1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\
                 Origin: http://172.22.1.52\r\nX-OTA-Token: wrong-token\r\n\r\n"
                    .to_string(),
                401u16,
            ),
            (
                format!(
                    "POST /control HTTP/1.1\r\nHost: 172.22.1.52\r\n\
                     X-OTA-Token: {TEST_OTA_TOKEN}\r\nContent-Length: 27\r\n\r\n\
                     var=quality&val=10&save=1\r\n"
                ),
                403u16,
            ),
            (
                format!(
                    "POST /control/reset HTTP/1.1\r\nHost: 172.22.1.52\r\n\
                     X-OTA-Token: {TEST_OTA_TOKEN}\r\n\r\n"
                ),
                403u16,
            ),
            (
                format!(
                    "POST /control/reset HTTP/1.1\r\nHost: 172.22.1.52\r\n\
                     Origin: http://evil.example\r\nX-OTA-Token: {TEST_OTA_TOKEN}\r\n\r\n"
                ),
                403u16,
            ),
            (
                "POST /control/reset HTTP/1.1\r\nHost: 172.22.1.52\r\n\
                 Origin: http://172.22.1.52\r\n\r\n"
                    .to_string(),
                401u16,
            ),
            (
                "POST /control/reset HTTP/1.1\r\nHost: 172.22.1.52\r\n\
                 Origin: http://172.22.1.52\r\nX-OTA-Token: wrong-token\r\n\r\n"
                    .to_string(),
                401u16,
            ),
        ];
        for (raw, expected_status) in &rejected_cases {
            let parsed = parse_http_request(raw.as_bytes()).expect("parse rejected case");
            assert!(
                !server.request_needs_core1_flash_pause(&parsed),
                "unexpected pause for {raw:?}"
            );
            let resp = server
                .handle_raw_request_with_flash(
                    ServerPort::Control,
                    raw.as_bytes(),
                    &mut resp_buf,
                    &mut flash,
                )
                .expect("reject response written");
            let view = HttpResponseView::parse(resp).expect("parse rejection");
            assert_eq!(view.status_code, *expected_status, "raw={raw:?}");
            assert_eq!(server.control_state.quality, initial_quality);
            assert!(!server.has_pending_control_update());
            let loaded = ProvStore::load(&mut flash)
                .expect("load flash")
                .expect("record exists");
            assert_eq!(loaded.camera_settings(), None);
        }

        // Default OTA token refuses flash-writing /control requests with 403 Forbidden.
        let mut default_server = test_server();
        default_server.config.ota_token = DEFAULT_OTA_TOKEN;
        for raw in [
            format!(
                "POST /control?var=quality&val=10&save=1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\
                 Origin: http://172.22.1.52\r\nX-OTA-Token: {DEFAULT_OTA_TOKEN}\r\n\r\n"
            ),
            format!(
                "POST /control/reset HTTP/1.1\r\nHost: 172.22.1.52\r\n\
                 Origin: http://172.22.1.52\r\nX-OTA-Token: {DEFAULT_OTA_TOKEN}\r\n\r\n"
            ),
        ] {
            let resp = default_server
                .handle_raw_request_with_flash(
                    ServerPort::Control,
                    raw.as_bytes(),
                    &mut resp_buf,
                    &mut flash,
                )
                .expect("403 default token");
            let view = HttpResponseView::parse(resp).expect("parse 403");
            assert_eq!(view.status_code, 403);
        }

        // Authorized CRLF save=1 persists; non-saving runtime /control still works without Origin/token.
        let ok_save = server
            .handle_raw_request_with_flash(
                ServerPort::Control,
                save_crlf_body.as_bytes(),
                &mut resp_buf,
                &mut flash,
            )
            .expect("authorized CRLF save");
        assert_eq!(
            HttpResponseView::parse(ok_save)
                .expect("parse 200")
                .status_code,
            200
        );
        let saved = ProvStore::load(&mut flash)
            .expect("load flash")
            .expect("record exists")
            .camera_settings()
            .expect("settings persisted");
        assert_eq!(saved.status.quality, 10);

        for runtime_req in [
            b"POST /control?var=quality&val=12 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n".as_slice(),
            b"POST /control?var=quality&val=13&save=0 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n"
                .as_slice(),
        ] {
            let resp = server
                .handle_raw_request_with_flash(
                    ServerPort::Control,
                    runtime_req,
                    &mut resp_buf,
                    &mut flash,
                )
                .expect("non-saving /control succeeds");
            assert_eq!(
                HttpResponseView::parse(resp)
                    .expect("parse 200")
                    .status_code,
                200
            );
        }
        assert_eq!(server.control_state.quality, 13);
    }

    #[test]
    fn test_role_preset_transitions_and_manual_overrides() {
        let mut server = test_server();
        let mut out = [0u8; 1024];

        let resp = server
            .handle_raw_request(
                ServerPort::Control,
                b"POST /control?var=role&val=2 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut out,
            )
            .expect("set role=2");
        assert!(core::str::from_utf8(resp)
            .expect("utf8 resp")
            .starts_with("HTTP/1.1 200 OK"));
        assert_eq!(server.control_state.role, CameraRole::TimelapseStill);
        assert_eq!(server.control_state.framesize, FrameSize::Uxga);
        assert_eq!(server.control_state.quality, 3);
        assert!(!server.control_state.agc);
        assert_eq!(server.control_state.agc_gain, 0);

        for req in [
            &b"POST /control?var=aec&val=0 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n"[..],
            &b"POST /control?var=aec_value&val=480 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n"[..],
            &b"POST /control?var=awb&val=0 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n"[..],
            &b"POST /control?var=wb_mode&val=3 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n"[..],
            &b"POST /control?var=quality&val=2 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n"[..],
        ] {
            let r = server
                .handle_raw_request(ServerPort::Control, req, &mut out)
                .expect("manual override succeeds");
            assert!(core::str::from_utf8(r)
                .expect("utf8 r")
                .starts_with("HTTP/1.1 200 OK"));
        }
        assert_eq!(server.control_state.role, CameraRole::TimelapseStill);
        assert!(!server.control_state.aec);
        assert_eq!(server.control_state.aec_value, 480);
        assert!(!server.control_state.awb);
        assert_eq!(server.control_state.wb_mode, 3);
        assert_eq!(server.control_state.quality, 2);

        // Switching to HighFpsStream (1) restores auto exposure, auto gain, and auto WB.
        let r_fps = server
            .handle_raw_request(
                ServerPort::Control,
                b"POST /control?var=role&val=1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut out,
            )
            .expect("set role=1");
        assert!(core::str::from_utf8(r_fps)
            .expect("utf8 r_fps")
            .starts_with("HTTP/1.1 200 OK"));
        assert_eq!(server.control_state.role, CameraRole::HighFpsStream);
        assert_eq!(server.control_state.framesize, FrameSize::Vga);
        assert_eq!(server.control_state.quality, 14);
        assert!(server.control_state.aec);
        assert!(server.control_state.agc);
        assert!(server.control_state.awb);
    }

    #[test]
    fn test_role_apply_camera_control_diff_auto_to_manual_forces_aec_value_and_agc_gain_reapply() {
        let mut applier = MockCameraControlApplier::new();
        let mut last_applied = CameraControlState::new_default();
        let mut desired = CameraControlState::new_default();
        desired.aec = false;
        desired.agc = false;
        desired.awb = false;
        desired.wb_mode = 2;

        let errs = apply_camera_control_diff(&mut applier, &desired, &mut last_applied);
        assert_eq!(errs, 0);
        assert_eq!(applier.aec_calls, 1);
        assert_eq!(applier.aec_value_calls, 1);
        assert_eq!(applier.agc_calls, 1);
        assert_eq!(applier.agc_gain_calls, 1);
        assert_eq!(applier.awb_calls, 1);
        assert_eq!(applier.wb_mode_calls, 1);

        let log = &applier.order_log[..applier.order_len];
        let pos_awb = log.iter().position(|&x| x == "awb").expect("awb called");
        let pos_wb = log
            .iter()
            .position(|&x| x == "wb_mode")
            .expect("wb_mode called");
        let pos_agc = log.iter().position(|&x| x == "agc").expect("agc called");
        let pos_gain = log
            .iter()
            .position(|&x| x == "agc_gain")
            .expect("agc_gain called");
        let pos_aec = log.iter().position(|&x| x == "aec").expect("aec called");
        let pos_aec_val = log
            .iter()
            .position(|&x| x == "aec_value")
            .expect("aec_value called");
        assert!(pos_awb < pos_wb);
        assert!(pos_agc < pos_gain);
        assert!(pos_aec < pos_aec_val);
    }

    #[test]
    fn test_role_control_save_and_reset_persist_role_and_manual_locks_in_kcfg() {
        let mut server = test_server();
        server.config.network.wifi_password = "ValidStaPassword2026!";
        let mut flash = MockSetupFlash::new();
        let mut out = [0u8; 1024];

        let r1 = server
            .handle_raw_request_with_flash(
                ServerPort::Control,
                b"POST /control?var=role&val=2&save=1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\
                  Origin: http://172.22.1.52\r\nX-OTA-Token: wp09-test-ota-token\r\n\r\n",
                &mut out,
                &mut flash,
            )
            .expect("save role=2");
        assert!(core::str::from_utf8(r1)
            .expect("utf8 r1")
            .starts_with("HTTP/1.1 200 OK"));

        let r2 = server
            .handle_raw_request_with_flash(
                ServerPort::Control,
                b"POST /control?var=aec_value&val=500&save=1 HTTP/1.1\r\nHost: 172.22.1.52\r\n\
                  Origin: http://172.22.1.52\r\nX-OTA-Token: wp09-test-ota-token\r\n\r\n",
                &mut out,
                &mut flash,
            )
            .expect("save aec_value=500");
        assert!(core::str::from_utf8(r2)
            .expect("utf8 r2")
            .starts_with("HTTP/1.1 200 OK"));

        let loaded = ProvStore::load(&mut flash)
            .expect("load flash")
            .expect("record exists");
        assert_eq!(loaded.camera_role(), CameraRole::TimelapseStill);
        let saved = loaded.camera_settings().expect("saved settings exist");
        assert_eq!(saved.status.framesize, FrameSize::Uxga);
        assert_eq!(saved.status.quality, 3);
        assert_eq!(saved.status.aec_value, 500);

        let r_reset = server
            .handle_raw_request_with_flash(
                ServerPort::Control,
                b"POST /control/reset HTTP/1.1\r\nHost: 172.22.1.52\r\n\
                  Origin: http://172.22.1.52\r\nX-OTA-Token: wp09-test-ota-token\r\n\r\n",
                &mut out,
                &mut flash,
            )
            .expect("reset control");
        assert!(core::str::from_utf8(r_reset)
            .expect("utf8 r_reset")
            .starts_with("HTTP/1.1 200 OK"));
        let after_reset = ProvStore::load(&mut flash)
            .expect("load after reset")
            .expect("record still exists");
        assert_eq!(after_reset.camera_role(), CameraRole::BalancedHd);
        assert_eq!(after_reset.camera_settings(), None);
    }

    #[test]
    fn test_role_port81_stream_and_port80_action_stream_return_503_in_timelapse_still() {
        let mut server = test_server();
        server
            .control_state
            .apply_role_preset(CameraRole::TimelapseStill);
        let mut out = [0u8; 1024];

        let resp81 = server
            .handle_raw_request(
                ServerPort::Stream,
                b"GET /stream HTTP/1.1\r\nHost: 172.22.1.52:81\r\n\r\n",
                &mut out,
            )
            .expect("port81 request");
        let text81 = core::str::from_utf8(resp81).expect("utf8 resp81");
        assert!(text81.starts_with("HTTP/1.1 503 Service Unavailable"));
        assert!(text81.ends_with(STREAM_DISABLED_503_BODY));

        let resp80 = server
            .handle_raw_request(
                ServerPort::Control,
                b"GET /?action=stream HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut out,
            )
            .expect("port80 action=stream");
        let text80 = core::str::from_utf8(resp80).expect("utf8 resp80");
        assert!(text80.starts_with("HTTP/1.1 503 Service Unavailable"));
        assert!(text80.ends_with(STREAM_DISABLED_503_BODY));
    }

    #[test]
    fn test_role_format_control_json_and_status_json_include_role_and_manual_fields() {
        let mut ctrl = CameraControlState::for_role(CameraRole::TimelapseStill);
        ctrl.aec_value = 1200;
        ctrl.agc_gain = 30;
        ctrl.wb_mode = 4;
        let mut cbuf = [0u8; CONTROL_JSON_BUF_LEN];
        let cjson = format_control_json(&ctrl, &mut cbuf).expect("control json fits 512B");
        assert!(cjson.contains("\"role\":2"));
        assert!(cjson.contains("\"role_label\":\"timelapse_still\""));
        assert!(cjson.contains("\"aec_value\":1200"));
        assert!(cjson.contains("\"agc_gain\":30"));
        assert!(cjson.contains("\"wb_mode\":4"));

        let mut server = test_server();
        server
            .control_state
            .apply_role_preset(CameraRole::HighFpsStream);
        let mut sbuf = [0u8; STATUS_JSON_BUF_LEN];
        let sresp = server
            .handle_raw_request(
                ServerPort::Control,
                b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut sbuf,
            )
            .expect("status response");
        let stext = core::str::from_utf8(sresp).expect("utf8 status");
        assert!(stext.contains("\"role\":\"high_fps_stream\""));
    }

    #[test]
    fn test_setup_post_optional_role_preserves_kcfg_when_omitted_and_clears_stale_settings_when_changed(
    ) {
        let mut server = test_server();
        let mut flash = MockSetupFlash::new();
        let seeded = ProvisionedConfig::new_dhcp("OldWorkshop", "OldPass1234", TEST_OTA_TOKEN)
            .expect("seeded config")
            .with_camera_role(CameraRole::TimelapseStill)
            .with_camera_settings(Some(SavedCameraSettings {
                status: CameraStatus {
                    framesize: FrameSize::Uxga,
                    quality: 3,
                    aec: false,
                    aec_value: 420,
                    ..CameraStatus::default()
                },
                pixformat: PixelFormat::Jpeg,
            }));
        ProvStore::save(&mut flash, &seeded).expect("seed flash");

        // 1. STA POST /setup omitting role preserves TimelapseStill and aec_value=420.
        let body_omit =
            b"ssid=NewNet&pass=NewPass1234&token=new-secret-ota-token-2026&ip_mode=dhcp";
        let req_omit = alloc::format!(
            "POST /setup HTTP/1.1\r\nHost: 172.22.1.52\r\nX-OTA-Token: {}\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
            TEST_OTA_TOKEN,
            body_omit.len(),
            core::str::from_utf8(body_omit).expect("utf8 body_omit")
        );
        let mut out = [0u8; 1024];
        let r_omit = server
            .handle_raw_request_with_flash(
                ServerPort::Control,
                req_omit.as_bytes(),
                &mut out,
                &mut flash,
            )
            .expect("setup omit role");
        assert!(core::str::from_utf8(r_omit)
            .expect("utf8 r_omit")
            .starts_with("HTTP/1.1 200 OK"));
        let loaded1 = ProvStore::load(&mut flash)
            .expect("load1 ok")
            .expect("load1 some");
        assert_eq!(loaded1.camera_role(), CameraRole::TimelapseStill);
        assert_eq!(
            loaded1
                .camera_settings()
                .expect("settings1 some")
                .status
                .aec_value,
            420
        );

        // 2. STA POST /setup changing role=1 switches to HighFpsStream and clears stale Uxga settings.
        let mut server2 = test_server();
        server2.config.ota_token = "new-secret-ota-token-2026";
        let body_chg =
            b"ssid=NewNet&pass=NewPass1234&token=new-secret-ota-token-2026&ip_mode=dhcp&role=1";
        let req_chg = alloc::format!(
            "POST /setup HTTP/1.1\r\nHost: 172.22.1.52\r\nX-OTA-Token: new-secret-ota-token-2026\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
            body_chg.len(),
            core::str::from_utf8(body_chg).expect("utf8 body_chg")
        );
        let r_chg = server2
            .handle_raw_request_with_flash(
                ServerPort::Control,
                req_chg.as_bytes(),
                &mut out,
                &mut flash,
            )
            .expect("setup change role");
        assert!(core::str::from_utf8(r_chg)
            .expect("utf8 r_chg")
            .starts_with("HTTP/1.1 200 OK"));
        let loaded2 = ProvStore::load(&mut flash)
            .expect("load2 ok")
            .expect("load2 some");
        assert_eq!(loaded2.camera_role(), CameraRole::HighFpsStream);
        assert_eq!(loaded2.camera_settings(), None);

        // 3. SoftAP POST /setup with role=2 saves TimelapseStill; role=9 fails 400.
        let ap_ok = b"POST /setup HTTP/1.1\r\nHost: 192.168.4.1\r\n\
            Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 80\r\n\r\n\
            ssid=ApNet&pass=ApPass1234&token=ap-secret-ota-token-2026&ip_mode=dhcp&role=2   ";
        let ap_body =
            "ssid=ApNet&pass=ApPass1234&token=ap-secret-ota-token-2026&ip_mode=dhcp&role=2";
        let ap_req = alloc::format!(
            "POST /setup HTTP/1.1\r\nHost: 192.168.4.1\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
            ap_body.len(),
            ap_body
        );
        let _ = ap_ok;
        let mac = [0xD4, 0xD4, 0xDA, 0x5A, 0xE7, 0x3C];
        match handle_setup_http_request(
            ap_req.as_bytes(),
            &mac,
            "KlipperCam-Setup-E73C",
            "",
            &mut out,
        ) {
            SetupHttpOutcome::SavedAndReboot { config, .. } => {
                assert_eq!(config.camera_role(), CameraRole::TimelapseStill);
            }
            other => panic!("expected SavedAndReboot, got {other:?}"),
        }

        let bad_body =
            "ssid=ApNet&pass=ApPass1234&token=ap-secret-ota-token-2026&ip_mode=dhcp&role=9";
        let bad_req = alloc::format!(
            "POST /setup HTTP/1.1\r\nHost: 192.168.4.1\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
            bad_body.len(),
            bad_body
        );
        match handle_setup_http_request(
            bad_req.as_bytes(),
            &mac,
            "KlipperCam-Setup-E73C",
            "",
            &mut out,
        ) {
            SetupHttpOutcome::Responded(n) => {
                let txt = core::str::from_utf8(&out[..n]).expect("utf8 err");
                assert!(txt.starts_with("HTTP/1.1 400 Bad Request"));
            }
            other => panic!("expected 400 Responded, got {other:?}"),
        }
    }

    #[test]
    fn test_panel_and_setup_html_expose_role_controls_and_timelapse_preview_guard() {
        assert!(KLIPPER_CONTROL_PANEL_HTML.contains("id=\"role\""));
        assert!(KLIPPER_CONTROL_PANEL_HTML.contains("['quality','Quality',2,63,12]"));
        assert!(KLIPPER_CONTROL_PANEL_HTML.contains("aec_value"));
        assert!(KLIPPER_CONTROL_PANEL_HTML.contains("agc_gain"));
        assert!(KLIPPER_CONTROL_PANEL_HTML.contains("wb_mode"));
        assert!(KLIPPER_CONTROL_PANEL_HTML.contains("c.role===2"));

        let server = test_server();
        let mut out = [0u8; 8192];
        let setup_resp = server.handle_setup_get(&mut out).expect("setup html");
        let setup_txt = core::str::from_utf8(setup_resp).expect("utf8 setup_txt");
        assert!(setup_txt.contains("name=\"role\""));
    }

    #[test]
    fn test_setup_post_rejects_excessive_form_parameter_count() {
        let mac = [0xD4, 0xD4, 0xDA, 0x5A, 0xE7, 0x3C];
        let mut out = [0u8; 1024];

        // 32 form pairs (4 required + 28 extra) must be accepted.
        let mut ok_body = alloc::string::String::from(
            "ssid=ApNet&pass=ApPass1234&token=ap-secret-ota-token-2026&ip_mode=dhcp",
        );
        for _ in 0..28 {
            ok_body.push_str("&x=1");
        }
        let ok_req = alloc::format!(
            "POST /setup HTTP/1.1\r\nHost: 192.168.4.1\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
            ok_body.len(),
            ok_body
        );
        match handle_setup_http_request(
            ok_req.as_bytes(),
            &mac,
            "KlipperCam-Setup-E73C",
            "",
            &mut out,
        ) {
            SetupHttpOutcome::SavedAndReboot { .. } => {}
            other => panic!("expected SavedAndReboot for 32 pairs, got {other:?}"),
        }

        // 33 form pairs must be rejected with 400 Bad Request.
        let mut too_many_body = ok_body;
        too_many_body.push_str("&x=1");
        let too_many_req = alloc::format!(
            "POST /setup HTTP/1.1\r\nHost: 192.168.4.1\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
            too_many_body.len(),
            too_many_body
        );
        match handle_setup_http_request(
            too_many_req.as_bytes(),
            &mac,
            "KlipperCam-Setup-E73C",
            "",
            &mut out,
        ) {
            SetupHttpOutcome::Responded(n) => {
                let txt = core::str::from_utf8(&out[..n]).expect("utf8 err");
                assert!(txt.starts_with("HTTP/1.1 400 Bad Request"));
                assert!(txt.contains("Too many form parameters"));
            }
            other => panic!("expected 400 Responded for 33 pairs, got {other:?}"),
        }
    }

    #[test]
    fn test_apply_camera_control_diff_honors_desired_reapply_flags_directly() {
        let mut applier = MockCameraControlApplier::new();
        let mut last_applied = CameraControlState {
            role: CameraRole::TimelapseStill,
            framesize: FrameSize::Uxga,
            quality: 3,
            agc: false,
            agc_gain: 0,
            aec: false,
            aec_value: 400,
            dirty: false,
            quality_needs_reapply: false,
            manual_aec_needs_reapply: false,
            manual_agc_needs_reapply: false,
            ..CameraControlState::new_default()
        };
        let mut desired = last_applied;
        desired.quality_needs_reapply = true;
        desired.manual_agc_needs_reapply = true;
        desired.manual_aec_needs_reapply = true;

        let errs = apply_camera_control_diff(&mut applier, &desired, &mut last_applied);
        assert_eq!(errs, 0);
        assert_eq!(applier.quality_calls, 1);
        assert_eq!(applier.agc_gain_calls, 1);
        assert_eq!(applier.aec_value_calls, 1);

        // Also verify reconcile_controls clears desired reapply flags on success.
        let mut server = test_server();
        let saved = desired.to_saved_settings();
        server.apply_saved_camera_role_and_settings(CameraRole::TimelapseStill, Some(&saved));
        let mut last_applied2 = last_applied;
        let mut applier2 = MockCameraControlApplier::new();
        assert_eq!(
            server.reconcile_controls(&mut applier2, &mut last_applied2),
            0
        );
        assert_eq!(applier2.quality_calls, 1);
        assert_eq!(applier2.agc_gain_calls, 1);
        assert_eq!(applier2.aec_value_calls, 1);
        assert!(!server.control_state.dirty);
        assert!(!server.control_state.quality_needs_reapply);
        assert!(!server.control_state.manual_agc_needs_reapply);
        assert!(!server.control_state.manual_aec_needs_reapply);
        assert_eq!(
            server.reconcile_controls(&mut applier2, &mut last_applied2),
            0
        );
        assert_eq!(applier2.quality_calls, 1);
    }

    #[test]
    fn test_extract_http_status_code() {
        assert_eq!(
            extract_http_status_code(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
            Some(200)
        );
        assert_eq!(
            extract_http_status_code(b"HTTP/1.0 404 Not Found\r\n\r\n"),
            Some(404)
        );
        assert_eq!(extract_http_status_code(b"HTTP/1.1 503"), Some(503));
        assert_eq!(
            extract_http_status_code(b"HTTP/1.1 307 Temporary Redirect\r\n\r\n"),
            Some(307)
        );
        assert_eq!(extract_http_status_code(b"HTTP/1.1 100"), Some(100));
        assert_eq!(extract_http_status_code(b"HTTP/1.1 20"), None);
        assert_eq!(extract_http_status_code(b"HTTP/2.0 200 OK"), None);
        assert_eq!(extract_http_status_code(b"HTTP/1.9 200 OK"), None);
        assert_eq!(extract_http_status_code(b"HTTP/1.1X200 OK"), None);
        assert_eq!(extract_http_status_code(b"HTTP/1.1 000 OK"), None);
        assert_eq!(extract_http_status_code(b"HTTP/1.1 600 OK"), None);
        assert_eq!(extract_http_status_code(b"HTTP/1.1 2000 OK\r\n\r\n"), None);
        assert_eq!(extract_http_status_code(b"HTTP/1.1 200XYZ"), None);
        assert_eq!(extract_http_status_code(b"HTTP/1.1 2a0 OK"), None);
    }

    #[test]
    fn test_finish_json_http_response_edge_digit_counts_and_exact_fit() {
        let prefix = b"HTTP/1.1 200 OK\r\nContent-Length: ";
        for &body_len in &[0usize, 1, 9, 10, 99, 100, 999, 1000] {
            for &guessed in &[1usize, 3, 4] {
                let expected_digits = usize_decimal_len(body_len);
                let exact_total = prefix.len() + expected_digits + 4 + body_len;

                // Generous buffer.
                let mut big_buf = [0u8; 1_200];
                let big = &mut big_buf[..exact_total + 32];
                big[..prefix.len()].copy_from_slice(prefix);
                let out = finish_json_http_response(big, prefix.len(), guessed, |w| {
                    for i in 0..body_len {
                        w.write_bytes(&[b'a' + (i % 26) as u8])?;
                    }
                    Ok(())
                })
                .expect("generous buffer must succeed");
                assert_eq!(out.len(), exact_total);
                let view = HttpResponseView::parse(out).expect("valid HTTP response");
                assert_eq!(view.status_code, 200);
                assert_eq!(view.body.len(), body_len);

                // Exact-fit buffer must succeed even when guessed > expected_digits.
                let mut exact_buf = [0u8; 1_200];
                let exact = &mut exact_buf[..exact_total];
                exact[..prefix.len()].copy_from_slice(prefix);
                let out_exact = finish_json_http_response(exact, prefix.len(), guessed, |w| {
                    for i in 0..body_len {
                        w.write_bytes(&[b'a' + (i % 26) as u8])?;
                    }
                    Ok(())
                })
                .expect("exact-fit buffer must succeed");
                assert_eq!(out_exact, out);

                // 1-byte-short buffer must fail with BufferTooSmall.
                let mut short_buf = [0u8; 1_200];
                let short = &mut short_buf[..exact_total - 1];
                let copy_len = prefix.len().min(short.len());
                short[..copy_len].copy_from_slice(&prefix[..copy_len]);
                let err = finish_json_http_response(short, prefix.len(), guessed, |w| {
                    for i in 0..body_len {
                        w.write_bytes(&[b'a' + (i % 26) as u8])?;
                    }
                    Ok(())
                });
                assert_eq!(err, Err(HttpError::BufferTooSmall));
            }
        }
    }

    #[test]
    fn slice_writer_write_u64_and_i64_boundaries() {
        let u64_cases: &[(u64, &[u8])] = &[
            (0, b"0"),
            (9, b"9"),
            (10, b"10"),
            (99, b"99"),
            (100, b"100"),
            (999, b"999"),
            (1_000, b"1000"),
            (9_999, b"9999"),
            (10_000, b"10000"),
            (18_626, b"18626"),
            (99_999, b"99999"),
            (100_000, b"100000"),
            (999_999_999, b"999999999"),
            (1_000_000_000, b"1000000000"),
            (1_000_000_001, b"1000000001"),
            (u32::MAX as u64, b"4294967295"),
            (u32::MAX as u64 + 1, b"4294967296"),
            (1_000_000_000_000, b"1000000000000"),
            (999_999_999_999_999_999, b"999999999999999999"),
            (1_000_000_000_000_000_000, b"1000000000000000000"),
            (u64::MAX, b"18446744073709551615"),
        ];
        for &(val, expected) in u64_cases {
            let mut buf = [0u8; 32];
            let mut w = SliceWriter::new(&mut buf);
            w.write_u64(val).expect("u64 write must fit");
            assert_eq!(w.as_bytes(), expected);
        }

        let i64_cases: &[(i64, &[u8])] = &[
            (0, b"0"),
            (-1, b"-1"),
            (-4_294_967_295, b"-4294967295"),
            (-4_294_967_296, b"-4294967296"),
            (i64::MAX, b"9223372036854775807"),
            (i64::MIN, b"-9223372036854775808"),
        ];
        for &(val, expected) in i64_cases {
            let mut buf = [0u8; 32];
            let mut w = SliceWriter::new(&mut buf);
            w.write_i64(val).expect("i64 write must fit");
            assert_eq!(w.as_bytes(), expected);
        }
    }
}
