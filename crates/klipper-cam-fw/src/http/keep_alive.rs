//! Bounded `#![no_std]`, zero-allocation, zero-`.bss` HTTP/1.1 `Keep-Alive`
//! policy, connection state machine, `Connection` header parser, response
//! header formatter, and pipelined request buffer compaction for Port 80.

use crate::ota::OTA_PARTITION_MAX_SIZE;

use super::{
    ensure_http, find_header_end, is_http_tchar, parse_http_request, query_has_pair, HttpError,
    HttpMethod, HttpRequest, ServerPort, SliceWriter, MAX_URL_QUERY_LEN,
};

/// Hard upper bound on HTTP requests served over one Port 80 `Keep-Alive` TCP
/// connection (`<= 64`).
pub const PORT80_KEEP_ALIVE_MAX_REQUESTS_LIMIT: u16 = 64;

/// Default maximum HTTP requests per Port 80 `Keep-Alive` TCP connection.
pub const PORT80_KEEP_ALIVE_DEFAULT_MAX_REQUESTS: u16 = 64;

/// Default idle timeout as `u16` milliseconds (`5_000`) for zero-cast
/// internal storage in [`Port80KeepAlivePolicy`].
const DEFAULT_IDLE_TIMEOUT_MS_U16: u16 = 5_000;

/// Hard upper bound on idle dwell time for a Port 80 `Keep-Alive` socket in
/// milliseconds (`5_000 ms`).
pub const PORT80_KEEP_ALIVE_IDLE_TIMEOUT_MS_LIMIT: u64 = DEFAULT_IDLE_TIMEOUT_MS_U16 as u64;

/// Default idle timeout for a Port 80 `Keep-Alive` socket in milliseconds.
pub const PORT80_KEEP_ALIVE_DEFAULT_IDLE_TIMEOUT_MS: u64 = DEFAULT_IDLE_TIMEOUT_MS_U16 as u64;

/// Default active Port 80 socket count that triggers saturation preemption and
/// forces `Connection: close` on replies (`4` sockets).
pub const PORT80_KEEP_ALIVE_DEFAULT_SATURATION_SOCKETS: u8 = 4;

/// Minimum allowed saturation socket threshold (`1`).
pub const PORT80_KEEP_ALIVE_MIN_SATURATION_SOCKETS: u8 = 1;

/// Maximum Port 80 pool size accepted by [`Port80KeepAlivePolicy`] and
/// [`select_preemption_victim`].
const MAX_PORT80_POOL_SOCKETS: usize = 16;

/// Maximum single `Connection` header field length in bytes.
const MAX_CONNECTION_HEADER_LEN: usize = 256;

/// Maximum comma-separated tokens accepted in one `Connection` header field.
const MAX_CONNECTION_TOKENS: usize = 16;

/// Maximum buffered request length accepted by [`parse_framed_http_request`].
const MAX_FRAMED_REQUEST_BUF_LEN: usize = OTA_PARTITION_MAX_SIZE + 4096;

/// Parsed `Connection` header directive from an HTTP/1.x request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnectionHeader {
    /// Neither `close` nor `keep-alive` appeared in request `Connection`
    /// headers.
    Unspecified,
    /// `keep-alive` appeared in a request `Connection` header (and `close` did
    /// not).
    KeepAlive,
    /// `close` appeared in a request `Connection` header (`close` always takes
    /// precedence over `keep-alive`).
    Close,
}

/// Wire-level connection disposition emitted in Port 80 HTTP responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResponseConnection {
    /// Emit `Connection: close\r\n` and close the TCP socket after TX drains.
    Close,
    /// Emit `Connection: keep-alive\r\nKeep-Alive: timeout=..., max=...\r\n`
    /// and keep the TCP socket open after TX drains.
    KeepAlive {
        /// Idle timeout advertised in `Keep-Alive: timeout=<secs>` (floor
        /// seconds).
        timeout_secs: u16,
        /// Remaining requests allowed after the current response (`1..=63`).
        max_remaining: u16,
    },
}

impl ResponseConnection {
    /// Returns `true` when this disposition keeps the TCP connection open.
    #[must_use]
    #[inline]
    pub const fn is_keep_alive(self) -> bool {
        matches!(self, Self::KeepAlive { .. })
    }
}

/// Bounded Port 80 HTTP/1.1 `Keep-Alive` policy (zero `.bss`, `Copy` value).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Port80KeepAlivePolicy {
    max_requests: u16,
    idle_timeout_ms: u16,
    saturation_threshold: u8,
    enabled: bool,
}

impl Port80KeepAlivePolicy {
    /// Default bounded Port 80 policy: `64` requests max, `5_000 ms` idle
    /// timeout, `4`-socket saturation preemption threshold.
    pub const DEFAULT: Self = Self {
        max_requests: PORT80_KEEP_ALIVE_DEFAULT_MAX_REQUESTS,
        idle_timeout_ms: DEFAULT_IDLE_TIMEOUT_MS_U16,
        saturation_threshold: PORT80_KEEP_ALIVE_DEFAULT_SATURATION_SOCKETS,
        enabled: true,
    };

    /// Policy that forces `Connection: close` on every Port 80 response.
    pub const DISABLED: Self = Self {
        max_requests: 1,
        idle_timeout_ms: DEFAULT_IDLE_TIMEOUT_MS_U16,
        saturation_threshold: PORT80_KEEP_ALIVE_MIN_SATURATION_SOCKETS,
        enabled: false,
    };

    /// Constructs a validated bounded [`Port80KeepAlivePolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`HttpError::MalformedRequest`] if `max_requests` is outside
    /// `1..=64`, `idle_timeout_ms` is outside `1..=5_000`, or
    /// `saturation_threshold` is outside `1..=16`.
    pub fn new(
        max_requests: u16,
        idle_timeout_ms: u64,
        saturation_threshold: u8,
    ) -> Result<Self, HttpError> {
        ensure_http(max_requests >= 1, HttpError::MalformedRequest)?;
        ensure_http(
            max_requests <= PORT80_KEEP_ALIVE_MAX_REQUESTS_LIMIT,
            HttpError::MalformedRequest,
        )?;
        ensure_http(idle_timeout_ms >= 1, HttpError::MalformedRequest)?;
        ensure_http(
            idle_timeout_ms <= PORT80_KEEP_ALIVE_IDLE_TIMEOUT_MS_LIMIT,
            HttpError::MalformedRequest,
        )?;
        ensure_http(
            saturation_threshold >= PORT80_KEEP_ALIVE_MIN_SATURATION_SOCKETS,
            HttpError::MalformedRequest,
        )?;
        ensure_http(
            usize::from(saturation_threshold) <= MAX_PORT80_POOL_SOCKETS,
            HttpError::MalformedRequest,
        )?;
        let timeout_u16 =
            u16::try_from(idle_timeout_ms).map_err(|_| HttpError::MalformedRequest)?;
        Ok(Self {
            max_requests,
            idle_timeout_ms: timeout_u16,
            saturation_threshold,
            enabled: true,
        })
    }

    /// Returns the maximum requests permitted on one Port 80 TCP connection.
    #[must_use]
    #[inline]
    pub const fn max_requests(self) -> u16 {
        self.max_requests
    }

    /// Returns the bounded idle timeout in milliseconds (`<= 5_000`).
    #[must_use]
    #[inline]
    pub const fn idle_timeout_ms(self) -> u64 {
        self.idle_timeout_ms as u64
    }

    /// Returns the conservative floor idle timeout in whole seconds for the
    /// `Keep-Alive: timeout=<secs>` response header.
    #[must_use]
    #[inline]
    pub const fn idle_timeout_secs(self) -> u16 {
        self.idle_timeout_ms / 1_000
    }

    /// Returns the active Port 80 socket count that activates saturation
    /// preemption.
    #[must_use]
    #[inline]
    pub const fn saturation_threshold(self) -> u8 {
        self.saturation_threshold
    }

    /// Returns `true` if `Keep-Alive` is enabled under this policy.
    #[must_use]
    #[inline]
    pub const fn is_enabled(self) -> bool {
        self.enabled
    }

    /// Returns `true` when `active_p80_sockets` meets or exceeds the
    /// saturation preemption threshold (`>= 4` by default).
    #[must_use]
    #[inline]
    pub const fn is_saturated(self, active_p80_sockets: u8) -> bool {
        active_p80_sockets >= self.saturation_threshold
    }
}

impl Default for Port80KeepAlivePolicy {
    #[inline]
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Per-tick inputs passed from the Port 80 socket loop (`fw-arch`) into
/// `Keep-Alive` planning, dispatch, and idle preemption checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeepAliveContext {
    /// Active Port 80 `Keep-Alive` bounds.
    pub policy: Port80KeepAlivePolicy,
    /// Number of currently active Port 80 TCP connections across the pool.
    pub active_p80_sockets: u8,
    /// Current monotonic uptime timestamp in milliseconds.
    pub now_ms: u64,
}

impl KeepAliveContext {
    /// Creates a [`KeepAliveContext`] for one socket-loop evaluation tick.
    #[must_use]
    #[inline]
    pub const fn new(policy: Port80KeepAlivePolicy, active_p80_sockets: u8, now_ms: u64) -> Self {
        Self {
            policy,
            active_p80_sockets,
            now_ms,
        }
    }
}

/// Lifecycle phase of one Port 80 TCP connection under HTTP/1.1 `Keep-Alive`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeepAlivePhase {
    /// Waiting for request headers or body on an accepted or reused socket.
    Idle,
    /// Transmitting a `Keep-Alive` response; returns to [`Self::Idle`] when TX
    /// drains.
    SendingKeepAlive,
    /// Transmitting a terminal response; must close TCP when TX drains.
    SendingClose,
    /// Connection is closing or closed and may not serve further requests.
    Closing,
}

/// Action returned by [`KeepAliveConnState::poll_idle`] for an idle socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeepAliveIdleAction {
    /// Keep the connection open and continue waiting for request bytes.
    Wait,
    /// Close an idle reused `Keep-Alive` connection immediately because Port
    /// 80 reached its socket saturation threshold (`>= 4` active sockets).
    PreemptClose,
    /// Close the connection because its bounded idle timeout (`<= 5_000 ms`)
    /// elapsed.
    TimeoutClose,
}

/// Action returned by [`KeepAliveConnState::on_response_flushed`] once TCP TX
/// drains to `send_queue() == 0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PostTxAction {
    /// Keep the TCP socket open and wait for (or immediately parse leftover)
    /// the next HTTP request on the same socket.
    KeepOpen,
    /// Initiate graceful TCP `FIN` close (`sock.close()`) on the socket.
    CloseSocket,
}

/// Per-socket Port 80 HTTP/1.1 `Keep-Alive` state machine (`16` bytes, `Copy`,
/// zero `.bss`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeepAliveConnState {
    phase: KeepAlivePhase,
    idle_armed: bool,
    requests_served: u16,
    idle_since_ms: u64,
}

impl KeepAliveConnState {
    /// Zero-initialized disconnected state suitable for `const` array
    /// initialization in `Port80WorkerState`.
    pub const EMPTY: Self = Self {
        phase: KeepAlivePhase::Idle,
        idle_armed: false,
        requests_served: 0,
        idle_since_ms: 0,
    };

    /// Arms a newly accepted TCP connection at monotonic timestamp `now_ms`.
    #[inline]
    pub fn on_accept(&mut self, now_ms: u64) {
        self.phase = KeepAlivePhase::Idle;
        self.idle_armed = true;
        self.requests_served = 0;
        self.idle_since_ms = now_ms;
    }

    /// Resets connection state when a socket returns to TCP `Listen`.
    #[inline]
    pub fn on_reset(&mut self) {
        *self = Self::EMPTY;
    }

    /// Transitions the connection to [`KeepAlivePhase::Closing`].
    #[inline]
    pub fn mark_closing(&mut self) {
        self.phase = KeepAlivePhase::Closing;
        self.idle_armed = false;
    }

    /// Returns the current [`KeepAlivePhase`].
    #[must_use]
    #[inline]
    pub const fn phase(&self) -> KeepAlivePhase {
        self.phase
    }

    /// Returns the number of requests committed on this TCP connection.
    #[must_use]
    #[inline]
    pub const fn requests_served(&self) -> u16 {
        self.requests_served
    }

    /// Returns the monotonic millisecond timestamp when the current idle
    /// period began.
    #[must_use]
    #[inline]
    pub const fn idle_since_ms(&self) -> u64 {
        self.idle_since_ms
    }

    /// Returns the remaining request budget on this connection under `policy`.
    #[must_use]
    #[inline]
    pub const fn remaining_requests(&self, policy: Port80KeepAlivePolicy) -> u16 {
        policy.max_requests.saturating_sub(self.requests_served)
    }

    /// Evaluates the wire-level [`ResponseConnection`] for `req` without
    /// mutating `self`.
    ///
    /// Forces [`ResponseConnection::Close`] on disabled policy, non-`Idle`
    /// state, `reboot_scheduled`, ineligible endpoints (`/update`, `/setup`,
    /// `/panel`, `/stream`, `/control/reset`, `/`, Port 81), HTTP/1.0 without
    /// explicit `Connection: keep-alive`, explicit `Connection: close`,
    /// exhausted request budget (`>= max_requests`), or socket saturation
    /// (`active_p80_sockets >= saturation_threshold`).
    ///
    /// # Errors
    ///
    /// Returns [`HttpError::MalformedRequest`] if `req`, `ctx.policy`, or
    /// `self` violates invariants.
    pub fn plan_response(
        &self,
        req: &HttpRequest<'_>,
        port: ServerPort,
        reboot_scheduled: bool,
        ctx: KeepAliveContext,
    ) -> Result<ResponseConnection, HttpError> {
        ensure_http(!req.path.is_empty(), HttpError::MalformedRequest)?;
        ensure_http(req.version.len() == 8, HttpError::MalformedRequest)?;
        ensure_http(ctx.policy.max_requests >= 1, HttpError::MalformedRequest)?;
        ensure_http(
            ctx.policy.max_requests <= PORT80_KEEP_ALIVE_MAX_REQUESTS_LIMIT,
            HttpError::MalformedRequest,
        )?;
        ensure_http(
            u64::from(ctx.policy.idle_timeout_ms) >= 1,
            HttpError::MalformedRequest,
        )?;
        ensure_http(
            u64::from(ctx.policy.idle_timeout_ms) <= PORT80_KEEP_ALIVE_IDLE_TIMEOUT_MS_LIMIT,
            HttpError::MalformedRequest,
        )?;
        ensure_http(
            ctx.policy.saturation_threshold >= PORT80_KEEP_ALIVE_MIN_SATURATION_SOCKETS,
            HttpError::MalformedRequest,
        )?;
        ensure_http(
            usize::from(ctx.policy.saturation_threshold) <= MAX_PORT80_POOL_SOCKETS,
            HttpError::MalformedRequest,
        )?;
        ensure_http(
            self.requests_served <= PORT80_KEEP_ALIVE_MAX_REQUESTS_LIMIT,
            HttpError::MalformedRequest,
        )?;

        if !ctx.policy.is_enabled()
            || self.phase != KeepAlivePhase::Idle
            || reboot_scheduled
            || !is_keep_alive_eligible_request(port, req)
            || !req.client_wants_keep_alive()
            || ctx.policy.is_saturated(ctx.active_p80_sockets)
        {
            return Ok(ResponseConnection::Close);
        }

        let next_served = self.requests_served.saturating_add(1);
        if next_served >= ctx.policy.max_requests {
            return Ok(ResponseConnection::Close);
        }

        let max_remaining = ctx.policy.max_requests - next_served;
        Ok(ResponseConnection::KeepAlive {
            timeout_secs: ctx.policy.idle_timeout_secs(),
            max_remaining,
        })
    }

    /// Commits a formatted response's actual HTTP `status_code` and `planned`
    /// disposition into this connection's state machine.
    ///
    /// Any non-`2xx` status (`4xx`/`5xx`/`3xx`) or newly scheduled reboot
    /// forces [`KeepAlivePhase::SendingClose`] and returns
    /// [`ResponseConnection::Close`].
    ///
    /// # Errors
    ///
    /// Returns [`HttpError::MalformedRequest`] if `status_code` is not a valid
    /// HTTP status code (`100..=599`), `self` is not [`KeepAlivePhase::Idle`],
    /// or the bounded request cap (`64`) is already exhausted.
    pub fn commit_response(
        &mut self,
        status_code: u16,
        planned: ResponseConnection,
        reboot_scheduled: bool,
        now_ms: u64,
    ) -> Result<ResponseConnection, HttpError> {
        ensure_http(
            (100..=599).contains(&status_code),
            HttpError::MalformedRequest,
        )?;
        ensure_http(
            self.phase == KeepAlivePhase::Idle,
            HttpError::MalformedRequest,
        )?;
        ensure_http(
            self.requests_served < PORT80_KEEP_ALIVE_MAX_REQUESTS_LIMIT,
            HttpError::MalformedRequest,
        )?;

        let next_served = self.requests_served + 1;
        ensure_http(
            next_served <= PORT80_KEEP_ALIVE_MAX_REQUESTS_LIMIT,
            HttpError::MalformedRequest,
        )?;

        let is_2xx = (200..=299).contains(&status_code);
        let final_conn = match planned {
            ResponseConnection::KeepAlive {
                timeout_secs,
                max_remaining,
            } if is_2xx
                && !reboot_scheduled
                && next_served < PORT80_KEEP_ALIVE_MAX_REQUESTS_LIMIT =>
            {
                ensure_http(
                    (1..PORT80_KEEP_ALIVE_MAX_REQUESTS_LIMIT).contains(&max_remaining),
                    HttpError::MalformedRequest,
                )?;
                self.phase = KeepAlivePhase::SendingKeepAlive;
                ResponseConnection::KeepAlive {
                    timeout_secs,
                    max_remaining,
                }
            }
            _ => {
                self.phase = KeepAlivePhase::SendingClose;
                ResponseConnection::Close
            }
        };
        self.requests_served = next_served;
        self.idle_since_ms = now_ms;
        self.idle_armed = false;
        Ok(final_conn)
    }

    /// Advances the connection state after all response bytes flush out of the
    /// TCP send queue (`tx_off >= tx_len && send_queue == 0`).
    ///
    /// # Errors
    ///
    /// Returns [`HttpError::MalformedRequest`] if invoked while already
    /// [`KeepAlivePhase::Idle`] or if state invariants are violated.
    pub fn on_response_flushed(&mut self, now_ms: u64) -> Result<PostTxAction, HttpError> {
        ensure_http(
            self.phase != KeepAlivePhase::Idle,
            HttpError::MalformedRequest,
        )?;
        ensure_http(
            self.requests_served <= PORT80_KEEP_ALIVE_MAX_REQUESTS_LIMIT,
            HttpError::MalformedRequest,
        )?;
        ensure_http(
            self.requests_served >= 1 || self.phase == KeepAlivePhase::Closing,
            HttpError::MalformedRequest,
        )?;
        ensure_http(!self.idle_armed, HttpError::MalformedRequest)?;

        if self.phase == KeepAlivePhase::SendingKeepAlive {
            self.phase = KeepAlivePhase::Idle;
            self.idle_since_ms = now_ms;
            self.idle_armed = true;
            Ok(PostTxAction::KeepOpen)
        } else {
            self.phase = KeepAlivePhase::Closing;
            self.idle_armed = false;
            Ok(PostTxAction::CloseSocket)
        }
    }

    /// Evaluates idle timeout (`<= 5_000 ms`) and 4-socket saturation
    /// preemption for an idle Port 80 socket.
    ///
    /// Saturation preemption closes only idle reused `Keep-Alive` sockets
    /// (`requests_served > 0` with `buffered_rx_len == 0`) so brand-new
    /// connections and in-flight pipelined requests are never dropped.
    ///
    /// # Errors
    ///
    /// Returns [`HttpError::MalformedRequest`] if `ctx.policy` or `self`
    /// violates bounded invariants.
    pub fn poll_idle(
        &self,
        ctx: KeepAliveContext,
        buffered_rx_len: usize,
    ) -> Result<KeepAliveIdleAction, HttpError> {
        ensure_http(ctx.policy.max_requests >= 1, HttpError::MalformedRequest)?;
        ensure_http(
            ctx.policy.max_requests <= PORT80_KEEP_ALIVE_MAX_REQUESTS_LIMIT,
            HttpError::MalformedRequest,
        )?;
        ensure_http(
            u64::from(ctx.policy.idle_timeout_ms) >= 1,
            HttpError::MalformedRequest,
        )?;
        ensure_http(
            u64::from(ctx.policy.idle_timeout_ms) <= PORT80_KEEP_ALIVE_IDLE_TIMEOUT_MS_LIMIT,
            HttpError::MalformedRequest,
        )?;
        ensure_http(
            ctx.policy.saturation_threshold >= PORT80_KEEP_ALIVE_MIN_SATURATION_SOCKETS,
            HttpError::MalformedRequest,
        )?;
        ensure_http(
            usize::from(ctx.policy.saturation_threshold) <= MAX_PORT80_POOL_SOCKETS,
            HttpError::MalformedRequest,
        )?;
        ensure_http(
            self.requests_served <= PORT80_KEEP_ALIVE_MAX_REQUESTS_LIMIT,
            HttpError::MalformedRequest,
        )?;

        if self.phase != KeepAlivePhase::Idle {
            return Ok(KeepAliveIdleAction::Wait);
        }
        if self.idle_armed
            && ctx.now_ms.saturating_sub(self.idle_since_ms) >= ctx.policy.idle_timeout_ms()
        {
            return Ok(KeepAliveIdleAction::TimeoutClose);
        }
        if ctx.policy.is_saturated(ctx.active_p80_sockets)
            && self.requests_served > 0
            && buffered_rx_len == 0
        {
            return Ok(KeepAliveIdleAction::PreemptClose);
        }
        Ok(KeepAliveIdleAction::Wait)
    }
}

impl Default for KeepAliveConnState {
    #[inline]
    fn default() -> Self {
        Self::EMPTY
    }
}

/// Formatted Port 80 response paired with its verified HTTP status code and
/// committed [`ResponseConnection`] disposition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepAliveResponse<'a> {
    /// Formatted HTTP/1.1 response slice written into the caller buffer.
    pub bytes: &'a [u8],
    /// Parsed 3-digit HTTP status code emitted on the wire.
    pub status_code: u16,
    /// Committed connection disposition matching the wire `Connection:` header.
    pub connection: ResponseConnection,
}

impl KeepAliveResponse<'_> {
    /// Returns `true` when the response keeps the TCP connection open.
    #[must_use]
    #[inline]
    pub const fn keep_alive(&self) -> bool {
        self.connection.is_keep_alive()
    }
}

/// Result of parsing the leading HTTP/1.x request out of a persistent
/// receive buffer that may hold partial or pipelined requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramedRequestState<'a> {
    /// Complete request whose `body` slice is bounded strictly to
    /// `content_length` (or empty when `content_length` is absent).
    Complete {
        /// Parsed HTTP request borrowing strictly its own headers and body.
        request: HttpRequest<'a>,
        /// Total bytes belonging to this request (`header_len + body.len()`).
        consumed_len: usize,
        /// Trailing pipelined bytes remaining in the receive buffer after
        /// `consumed_len`.
        leftover_len: usize,
    },
    /// Headers parsed cleanly, but `content_length` requires more body bytes
    /// than currently buffered (`needed_total_len > raw.len()`).
    IncompleteBody {
        /// Parsed headers and currently available body prefix.
        request: HttpRequest<'a>,
        /// Total request byte length (`header_len + content_length`).
        needed_total_len: usize,
    },
    /// `\r\n\r\n` header terminator has not yet arrived in the receive buffer.
    IncompleteHeaders,
}

/// Returns `true` when `req` on `port` targets a Port 80 endpoint eligible for
/// HTTP/1.1 `Keep-Alive` (`/status`, `/snapshot`, `/?action=snapshot`, or
/// `/control`).
#[must_use]
pub fn is_keep_alive_eligible_request(port: ServerPort, req: &HttpRequest<'_>) -> bool {
    if !matches!(port, ServerPort::Control) {
        return false;
    }
    matches!(
        (req.method, req.path),
        (HttpMethod::Get, "/status" | "/snapshot")
            | (HttpMethod::Get | HttpMethod::Post, "/control")
    ) || (req.method == HttpMethod::Get
        && req.path == "/"
        && req
            .query
            .is_some_and(|q| q.len() <= MAX_URL_QUERY_LEN && query_has_pair(q, "action=snapshot")))
}

fn apply_connection_token(
    token: &[u8],
    current: ConnectionHeader,
) -> Result<ConnectionHeader, HttpError> {
    ensure_http(!token.is_empty(), HttpError::MalformedRequest)?;
    ensure_http(
        token.len() <= MAX_CONNECTION_HEADER_LEN,
        HttpError::MalformedRequest,
    )?;
    if token.eq_ignore_ascii_case(b"close") {
        Ok(ConnectionHeader::Close)
    } else if token.eq_ignore_ascii_case(b"keep-alive") && current != ConnectionHeader::Close {
        Ok(ConnectionHeader::KeepAlive)
    } else {
        Ok(current)
    }
}

/// Parses one RFC 9110 §7.6.1 `Connection` header value and merges its
/// `close` / `keep-alive` tokens into `current` (`close` always wins).
#[inline]
pub(crate) fn merge_connection_header(
    val: &str,
    current: ConnectionHeader,
) -> Result<ConnectionHeader, HttpError> {
    let bytes = val.as_bytes();
    if bytes.eq_ignore_ascii_case(b"close") {
        return Ok(ConnectionHeader::Close);
    }
    if bytes.eq_ignore_ascii_case(b"keep-alive") {
        return Ok(if current == ConnectionHeader::Close {
            ConnectionHeader::Close
        } else {
            ConnectionHeader::KeepAlive
        });
    }
    merge_connection_header_slow(val, current)
}

#[cold]
#[inline(never)]
fn merge_connection_header_slow(
    val: &str,
    current: ConnectionHeader,
) -> Result<ConnectionHeader, HttpError> {
    let bytes = val.as_bytes();
    ensure_http(val.is_ascii(), HttpError::MalformedRequest)?;
    ensure_http(
        bytes.len() <= MAX_CONNECTION_HEADER_LEN,
        HttpError::MalformedRequest,
    )?;

    let mut state = current;
    let mut tok_start: Option<usize> = None;
    let mut tok_end: usize = 0;
    let mut token_count: usize = 0;
    let mut in_trailing_ows = false;

    for idx in 0..MAX_CONNECTION_HEADER_LEN {
        if idx >= bytes.len() {
            break;
        }
        let b = bytes[idx];
        if b == b',' {
            if let Some(start) = tok_start {
                ensure_http(tok_end > start, HttpError::MalformedRequest)?;
                token_count += 1;
                ensure_http(
                    token_count <= MAX_CONNECTION_TOKENS,
                    HttpError::MalformedRequest,
                )?;
                state = apply_connection_token(&bytes[start..tok_end], state)?;
                tok_start = None;
                in_trailing_ows = false;
            }
        } else if b == b' ' || b == b'\t' {
            if tok_start.is_some() {
                in_trailing_ows = true;
            }
        } else {
            ensure_http(is_http_tchar(b), HttpError::MalformedRequest)?;
            ensure_http(!in_trailing_ows, HttpError::MalformedRequest)?;
            if tok_start.is_none() {
                tok_start = Some(idx);
            }
            tok_end = idx + 1;
        }
    }

    if let Some(start) = tok_start {
        token_count += 1;
        ensure_http(
            token_count <= MAX_CONNECTION_TOKENS,
            HttpError::MalformedRequest,
        )?;
        state = apply_connection_token(&bytes[start..tok_end], state)?;
    }

    Ok(state)
}

#[inline(never)]
fn write_keep_alive_connection_header(
    writer: &mut SliceWriter<'_>,
    timeout_secs: u16,
    max_remaining: u16,
) -> Result<(), HttpError> {
    ensure_http(max_remaining >= 1, HttpError::MalformedRequest)?;
    ensure_http(
        max_remaining <= PORT80_KEEP_ALIVE_MAX_REQUESTS_LIMIT,
        HttpError::MalformedRequest,
    )?;
    ensure_http(
        u64::from(timeout_secs) <= PORT80_KEEP_ALIVE_IDLE_TIMEOUT_MS_LIMIT / 1_000,
        HttpError::MalformedRequest,
    )?;
    writer.write_bytes(b"Connection: keep-alive\r\nKeep-Alive: timeout=")?;
    writer.write_u16(timeout_secs)?;
    writer.write_bytes(b", max=")?;
    writer.write_u16(max_remaining)?;
    writer.write_bytes(b"\r\n")
}

/// Writes `Connection: close\r\n` or
/// `Connection: keep-alive\r\nKeep-Alive: timeout=..., max=...\r\n` into
/// `writer` using [`SliceWriter::write_u16`] (`write_dec_u32` fast path).
///
/// # Errors
///
/// Returns [`HttpError::MalformedRequest`] if `KeepAlive` parameters exceed
/// policy caps, or [`HttpError::BufferTooSmall`] if `writer` lacks space.
#[inline]
pub fn write_connection_header(
    writer: &mut SliceWriter<'_>,
    conn: ResponseConnection,
) -> Result<(), HttpError> {
    let start_pos = writer.written_len();
    match conn {
        ResponseConnection::Close => {
            writer.write_bytes(b"Connection: close\r\n")?;
        }
        ResponseConnection::KeepAlive {
            timeout_secs,
            max_remaining,
        } => {
            write_keep_alive_connection_header(writer, timeout_secs, max_remaining)?;
        }
    }
    ensure_http(writer.written_len() > start_pos, HttpError::BufferTooSmall)
}

/// Parses the leading HTTP/1.x request from `raw`, framing `request.body`
/// strictly to `Content-Length` so trailing pipelined requests stay intact for
/// [`compact_request_buffer`].
///
/// # Errors
///
/// Returns [`HttpError::MalformedRequest`] or [`HttpError::InvalidUtf8`] when
/// a complete header block is syntactically invalid or exceeds framing bounds.
pub fn parse_framed_http_request(raw: &[u8]) -> Result<FramedRequestState<'_>, HttpError> {
    ensure_http(
        raw.len() <= MAX_FRAMED_REQUEST_BUF_LEN,
        HttpError::MalformedRequest,
    )?;
    if find_header_end(raw).is_none() {
        return Ok(FramedRequestState::IncompleteHeaders);
    }

    let req = parse_http_request(raw)?;
    ensure_http(req.header_len >= 16, HttpError::MalformedRequest)?;
    ensure_http(req.header_len <= raw.len(), HttpError::MalformedRequest)?;

    let expected_body = req.content_length.unwrap_or(0);
    let consumed_len = req
        .header_len
        .checked_add(expected_body)
        .ok_or(HttpError::MalformedRequest)?;
    ensure_http(consumed_len >= req.header_len, HttpError::MalformedRequest)?;

    if raw.len() < consumed_len {
        return Ok(FramedRequestState::IncompleteBody {
            request: req,
            needed_total_len: consumed_len,
        });
    }

    ensure_http(consumed_len <= raw.len(), HttpError::MalformedRequest)?;
    let framed_body = if expected_body > 0 {
        &raw[req.header_len..consumed_len]
    } else {
        &[]
    };
    ensure_http(
        framed_body.len() == expected_body,
        HttpError::MalformedRequest,
    )?;

    let framed_request = HttpRequest {
        body: framed_body,
        ..req
    };
    let leftover_len = raw.len() - consumed_len;
    Ok(FramedRequestState::Complete {
        request: framed_request,
        consumed_len,
        leftover_len,
    })
}

/// Compacts leftover pipelined request bytes in
/// `buf[consumed_len..*filled_len]` down to index `0` in-place, updating
/// `*filled_len` and returning the new leftover byte count.
///
/// # Errors
///
/// Returns [`HttpError::MalformedRequest`] if `*filled_len > buf.len()` or
/// `consumed_len > *filled_len`.
pub fn compact_request_buffer(
    buf: &mut [u8],
    filled_len: &mut usize,
    consumed_len: usize,
) -> Result<usize, HttpError> {
    let prev_filled = *filled_len;
    ensure_http(prev_filled <= buf.len(), HttpError::MalformedRequest)?;
    ensure_http(consumed_len <= prev_filled, HttpError::MalformedRequest)?;

    let leftover = prev_filled - consumed_len;
    ensure_http(leftover <= buf.len(), HttpError::MalformedRequest)?;
    ensure_http(
        consumed_len + leftover == prev_filled,
        HttpError::MalformedRequest,
    )?;

    if consumed_len > 0 && leftover > 0 {
        buf.copy_within(consumed_len..prev_filled, 0);
    }
    *filled_len = leftover;
    Ok(leftover)
}

/// Selects the oldest idle reused `Keep-Alive` socket index to preempt when
/// Port 80 reaches socket saturation (`active_p80_sockets >= threshold`).
///
/// Never preempts sockets with `requests_served == 0` (freshly accepted
/// connections awaiting their first request) or `buffered_rx_lens[i] > 0`
/// (pipelined/partial next request already buffered).
///
/// # Errors
///
/// Returns [`HttpError::MalformedRequest`] if slice lengths mismatch, exceed
/// `16` sockets, or `ctx.policy` violates bounds.
pub fn select_preemption_victim(
    conns: &[KeepAliveConnState],
    buffered_rx_lens: &[usize],
    ctx: KeepAliveContext,
) -> Result<Option<usize>, HttpError> {
    let err = HttpError::MalformedRequest;
    let sat = ctx.policy.saturation_threshold;
    let to_ms = ctx.policy.idle_timeout_ms;
    ensure_http(conns.len() == buffered_rx_lens.len(), err)?;
    ensure_http(conns.len() <= MAX_PORT80_POOL_SOCKETS, err)?;
    ensure_http(sat >= PORT80_KEEP_ALIVE_MIN_SATURATION_SOCKETS, err)?;
    ensure_http(usize::from(sat) <= MAX_PORT80_POOL_SOCKETS, err)?;
    ensure_http(to_ms >= 1, err)?;
    ensure_http(to_ms <= DEFAULT_IDLE_TIMEOUT_MS_U16, err)?;

    if !ctx.policy.is_saturated(ctx.active_p80_sockets) {
        return Ok(None);
    }

    let mut best: Option<(usize, u64, u16)> = None;
    for idx in 0..MAX_PORT80_POOL_SOCKETS {
        if idx >= conns.len() {
            break;
        }
        let conn = conns[idx];
        let eligible = conn.phase == KeepAlivePhase::Idle
            && conn.requests_served > 0
            && buffered_rx_lens[idx] == 0;
        if !eligible {
            continue;
        }
        let age = if conn.idle_armed {
            ctx.now_ms.saturating_sub(conn.idle_since_ms)
        } else {
            0
        };
        let better = best.is_none_or(|(_, b_age, b_srv)| {
            age > b_age || (age == b_age && conn.requests_served > b_srv)
        });
        if better {
            best = Some((idx, age, conn.requests_served));
        }
    }

    let victim = best.map(|(idx, _, _)| idx);
    ensure_http(victim.is_none_or(|idx| idx < conns.len()), err)?;
    Ok(victim)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::KlipperCamConfig;
    use crate::http::{CameraDriver, HttpResponseView, KlipperCamServer};
    use crate::ota::NoOpFlashStorage;

    fn test_server() -> KlipperCamServer<'static> {
        let mut cfg = KlipperCamConfig::WROVER_KIT_HD;
        cfg.ota_token = "miri-keepalive-test-token-2026";
        KlipperCamServer::new(cfg, CameraDriver::new_hd_default())
    }

    #[test]
    fn miri_connection_header_merge_and_boundaries() {
        assert_eq!(
            merge_connection_header("", ConnectionHeader::Unspecified),
            Ok(ConnectionHeader::Unspecified)
        );
        assert_eq!(
            merge_connection_header("keep-alive", ConnectionHeader::Unspecified),
            Ok(ConnectionHeader::KeepAlive)
        );
        assert_eq!(
            merge_connection_header(
                "X-Custom, Keep-Alive, Upgrade",
                ConnectionHeader::Unspecified
            ),
            Ok(ConnectionHeader::KeepAlive)
        );
        assert_eq!(
            merge_connection_header("keep-alive, close", ConnectionHeader::Unspecified),
            Ok(ConnectionHeader::Close)
        );
        assert_eq!(
            merge_connection_header("keep-alive", ConnectionHeader::Close),
            Ok(ConnectionHeader::Close)
        );
        assert_eq!(
            merge_connection_header("keep alive", ConnectionHeader::Unspecified),
            Err(HttpError::MalformedRequest)
        );
        assert_eq!(
            merge_connection_header("close;bad", ConnectionHeader::Unspecified),
            Err(HttpError::MalformedRequest)
        );

        // Exact 256-byte valid token succeeds; 257-byte token fails.
        let exact_256 = [b'a'; MAX_CONNECTION_HEADER_LEN];
        let exact_str = core::str::from_utf8(&exact_256).expect("ascii");
        assert_eq!(
            merge_connection_header(exact_str, ConnectionHeader::Unspecified),
            Ok(ConnectionHeader::Unspecified)
        );
        let over_256 = [b'a'; MAX_CONNECTION_HEADER_LEN + 1];
        let over_str = core::str::from_utf8(&over_256).expect("ascii");
        assert_eq!(
            merge_connection_header(over_str, ConnectionHeader::Unspecified),
            Err(HttpError::MalformedRequest)
        );
    }

    #[test]
    fn miri_framed_request_and_overlapping_buffer_compaction() {
        let req1 = b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n";
        let req2 = concat!(
            "POST /control HTTP/1.1\r\nHost: 172.22.1.52\r\n",
            "Content-Length: 18\r\n\r\nvar=quality&val=12",
        )
        .as_bytes();
        let req3 = b"GET /snapshot HTTP/1.1\r\nHost: 172.22.1.52\r\nConnection: close\r\n\r\n";

        let mut buf = [0u8; 256];
        let total = req1.len() + req2.len() + req3.len();
        buf[..req1.len()].copy_from_slice(req1);
        buf[req1.len()..req1.len() + req2.len()].copy_from_slice(req2);
        buf[req1.len() + req2.len()..total].copy_from_slice(req3);
        let mut filled = total;

        // Pass 1: overlapping copy_within shifts req2 + req3 down to index 0.
        let FramedRequestState::Complete {
            request: r1,
            consumed_len: c1,
            leftover_len: l1,
        } = parse_framed_http_request(&buf[..filled]).expect("frame 1")
        else {
            panic!("expected Complete for r1");
        };
        assert_eq!(r1.path, "/status");
        assert!(r1.body.is_empty());
        assert_eq!(r1.frame_consumed_len(filled), Some(req1.len()));
        assert_eq!(c1, req1.len());
        assert_eq!(l1, req2.len() + req3.len());
        assert_eq!(compact_request_buffer(&mut buf, &mut filled, c1), Ok(l1));
        assert_eq!(filled, l1);

        // Pass 2: incomplete body check before full body present.
        let partial_body_len = req2.len() - 5;
        let FramedRequestState::IncompleteBody {
            request: partial_r2,
            needed_total_len,
        } = parse_framed_http_request(&buf[..partial_body_len]).expect("partial body")
        else {
            panic!("expected IncompleteBody");
        };
        assert_eq!(partial_r2.path, "/control");
        assert_eq!(needed_total_len, req2.len());
        assert_eq!(partial_r2.frame_consumed_len(partial_body_len), None);

        // Full pass 2: exact 18-byte body isolated from req3.
        let FramedRequestState::Complete {
            request: r2,
            consumed_len: c2,
            leftover_len: l2,
        } = parse_framed_http_request(&buf[..filled]).expect("frame 2")
        else {
            panic!("expected Complete for r2");
        };
        assert_eq!(r2.body, b"var=quality&val=12");
        assert_eq!(c2, req2.len());
        assert_eq!(l2, req3.len());
        assert_eq!(compact_request_buffer(&mut buf, &mut filled, c2), Ok(l2));
        assert_eq!(&buf[..filled], req3);

        // Pass 3: full consumption sets filled to 0.
        let FramedRequestState::Complete {
            request: r3,
            consumed_len: c3,
            leftover_len: l3,
        } = parse_framed_http_request(&buf[..filled]).expect("frame 3")
        else {
            panic!("expected Complete for r3");
        };
        assert_eq!(r3.connection, ConnectionHeader::Close);
        assert_eq!(l3, 0);
        assert_eq!(compact_request_buffer(&mut buf, &mut filled, c3), Ok(0));
        assert_eq!(filled, 0);

        // Out-of-bounds compaction errors cleanly without panic.
        let mut bad_filled = 300usize;
        assert_eq!(
            compact_request_buffer(&mut buf, &mut bad_filled, 10),
            Err(HttpError::MalformedRequest)
        );
        let mut ok_filled = 10usize;
        assert_eq!(
            compact_request_buffer(&mut buf, &mut ok_filled, 11),
            Err(HttpError::MalformedRequest)
        );
    }

    #[test]
    fn miri_state_machine_lifecycle_preemption_and_server_parity() {
        let mut server = test_server();
        let mut flash = NoOpFlashStorage;
        let mut resp_buf = [0u8; 4096];
        let policy = Port80KeepAlivePolicy::new(3, 2_000, 4).expect("valid policy");
        let mut conn = KeepAliveConnState::EMPTY;
        conn.on_accept(100);

        let status_raw = b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n";
        let r1 = server
            .handle_raw_request_with_keep_alive(
                ServerPort::Control,
                status_raw,
                &mut conn,
                KeepAliveContext::new(policy, 1, 120),
                &mut resp_buf,
                &mut flash,
            )
            .expect("req 1");
        assert!(r1.keep_alive());
        let v1 = HttpResponseView::parse(r1.bytes).expect("parse 1");
        assert_eq!(v1.connection, Some("keep-alive"));
        assert_eq!(v1.keep_alive, Some("timeout=2, max=2"));
        assert_eq!(conn.on_response_flushed(130), Ok(PostTxAction::KeepOpen));

        let r2 = server
            .handle_raw_request_with_keep_alive(
                ServerPort::Control,
                b"GET /snapshot HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut conn,
                KeepAliveContext::new(policy, 2, 150),
                &mut resp_buf,
                &mut flash,
            )
            .expect("req 2");
        assert!(r2.keep_alive());
        let v2 = HttpResponseView::parse(r2.bytes).expect("parse 2");
        assert_eq!(v2.connection, Some("keep-alive"));
        assert_eq!(v2.keep_alive, Some("timeout=2, max=1"));
        assert_eq!(conn.on_response_flushed(160), Ok(PostTxAction::KeepOpen));

        // 3rd request hits policy.max_requests() == 3 -> forces Connection: close.
        let r3 = server
            .handle_raw_request_with_keep_alive(
                ServerPort::Control,
                b"GET /control HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut conn,
                KeepAliveContext::new(policy, 2, 170),
                &mut resp_buf,
                &mut flash,
            )
            .expect("req 3");
        assert!(!r3.keep_alive());
        let v3 = HttpResponseView::parse(r3.bytes).expect("parse 3");
        assert_eq!(v3.connection, Some("close"));
        assert_eq!(v3.keep_alive, None);
        assert_eq!(conn.on_response_flushed(180), Ok(PostTxAction::CloseSocket));

        // Reset socket and verify preemption victim selection under saturation.
        conn.on_reset();
        assert_eq!(conn.phase(), KeepAlivePhase::Idle);
        assert_eq!(conn.requests_served(), 0);
        assert_eq!(conn.idle_since_ms(), 0);

        let mut pool = [KeepAliveConnState::EMPTY; 4];
        let rx = [0usize; 4];
        pool[0].on_accept(10);
        pool[1].on_accept(10);
        let _ = server
            .handle_raw_request_with_keep_alive(
                ServerPort::Control,
                status_raw,
                &mut pool[1],
                KeepAliveContext::new(policy, 2, 20),
                &mut resp_buf,
                &mut flash,
            )
            .expect("prime slot 1");
        assert_eq!(pool[1].on_response_flushed(30), Ok(PostTxAction::KeepOpen));

        assert_eq!(
            select_preemption_victim(&pool, &rx, KeepAliveContext::new(policy, 4, 500)),
            Ok(Some(1))
        );
        assert_eq!(
            select_preemption_victim(&pool, &[0, 0], KeepAliveContext::new(policy, 4, 500)),
            Err(HttpError::MalformedRequest)
        );

        // 500 Camera busy on eligible /snapshot forces Connection: close.
        let mut busy_server = test_server();
        busy_server.camera.set_mutex_locked(true);
        let mut busy_conn = KeepAliveConnState::EMPTY;
        let busy_reply = busy_server
            .handle_raw_request_with_keep_alive(
                ServerPort::Control,
                b"GET /snapshot HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
                &mut busy_conn,
                KeepAliveContext::new(policy, 1, 600),
                &mut resp_buf,
                &mut flash,
            )
            .expect("500 camera busy");
        assert_eq!(busy_reply.status_code, 500);
        assert!(!busy_reply.keep_alive());
        let busy_view = HttpResponseView::parse(busy_reply.bytes).expect("parse 500");
        assert_eq!(busy_view.connection, Some("close"));
        assert_eq!(busy_view.keep_alive, None);
        assert_eq!(
            busy_conn.on_response_flushed(610),
            Ok(PostTxAction::CloseSocket)
        );
    }
}
