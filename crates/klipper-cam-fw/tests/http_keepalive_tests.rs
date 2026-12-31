//! Host integration tests for Port 80 bounded HTTP/1.1 `Keep-Alive`
//! (`klipper_cam_fw::http`).
//!
//! Exercises the public API surface consumed by `fw-arch`:
//! - HTTP/1.0 vs HTTP/1.1 defaults and explicit `Connection` token directives
//! - Eligible Port 80 replies (`/status`, `/snapshot`, `/?action=snapshot`,
//!   `/control`) emitting `Connection: keep-alive` + `Keep-Alive: timeout=..., max=...`
//! - Forced `Connection: close` on `/update`, reboot-scheduled replies,
//!   `4xx`/`5xx`, ineligible Port 80 routes, Port 81, and socket saturation
//! - Bounded `Port80KeepAlivePolicy` / `KeepAliveConnState` lifecycle (`<= 64`
//!   requests, `<= 5_000 ms` idle timeout, 4-socket saturation preemption)
//! - Pipelined and partial request framing plus in-place buffer compaction
//! - Zero-copy `/snapshot` header generation with `Keep-Alive` and CORS modes

use klipper_cam_fw::http::{
    compact_request_buffer, is_keep_alive_eligible_request, parse_framed_http_request,
    parse_http_request, select_preemption_victim, write_connection_header, write_snapshot_headers,
    write_snapshot_headers_with_connection, CameraDriver, ConnectionHeader, FramedRequestState,
    HttpError, HttpResponseView, KeepAliveConnState, KeepAliveContext, KeepAliveIdleAction,
    KeepAlivePhase, KlipperCamServer, Port80KeepAlivePolicy, PostTxAction, ResponseConnection,
    ServerPort, SliceWriter, PORT80_KEEP_ALIVE_DEFAULT_IDLE_TIMEOUT_MS,
    PORT80_KEEP_ALIVE_DEFAULT_MAX_REQUESTS, PORT80_KEEP_ALIVE_DEFAULT_SATURATION_SOCKETS,
    PORT80_KEEP_ALIVE_IDLE_TIMEOUT_MS_LIMIT, PORT80_KEEP_ALIVE_MAX_REQUESTS_LIMIT,
    SYNTHETIC_HD_JFIF_FRAME,
};
use klipper_cam_fw::{CameraRole, KlipperCamConfig, NoOpFlashStorage, OtaError, OtaFlashStorage};

struct FaultFlashStorage;

impl OtaFlashStorage for FaultFlashStorage {
    fn read_aligned(&mut self, _offset: u32, _buf: &mut [u8]) -> Result<(), OtaError> {
        Err(OtaError::FlashWriteError)
    }

    fn erase_range(&mut self, _offset: u32, _len: u32) -> Result<(), OtaError> {
        Err(OtaError::FlashWriteError)
    }

    fn write_aligned(&mut self, _offset: u32, _data: &[u8]) -> Result<(), OtaError> {
        Err(OtaError::FlashWriteError)
    }
}

const TEST_OTA_TOKEN: &str = "keepalive-test-ota-token-2026-xyz";

fn test_server() -> KlipperCamServer<'static> {
    let mut cfg = KlipperCamConfig::WROVER_KIT_HD;
    cfg.ota_token = TEST_OTA_TOKEN;
    KlipperCamServer::new(cfg, CameraDriver::new_hd_default())
}

fn default_ctx(active_sockets: u8, now_ms: u64) -> KeepAliveContext {
    KeepAliveContext::new(Port80KeepAlivePolicy::DEFAULT, active_sockets, now_ms)
}

#[test]
fn keep_alive_state_is_compact_zero_bss_value_type() {
    assert!(core::mem::size_of::<KeepAliveConnState>() <= 16);
    assert!(core::mem::size_of::<Port80KeepAlivePolicy>() <= 16);
    assert_eq!(PORT80_KEEP_ALIVE_MAX_REQUESTS_LIMIT, 64);
    assert_eq!(PORT80_KEEP_ALIVE_DEFAULT_MAX_REQUESTS, 64);
    assert_eq!(PORT80_KEEP_ALIVE_IDLE_TIMEOUT_MS_LIMIT, 5_000);
    assert_eq!(PORT80_KEEP_ALIVE_DEFAULT_IDLE_TIMEOUT_MS, 5_000);
    assert_eq!(PORT80_KEEP_ALIVE_DEFAULT_SATURATION_SOCKETS, 4);

    let policy = Port80KeepAlivePolicy::DEFAULT;
    assert!(policy.is_enabled());
    assert_eq!(policy.max_requests(), 64);
    assert_eq!(policy.idle_timeout_ms(), 5_000);
    assert_eq!(policy.idle_timeout_secs(), 5);
    assert_eq!(policy.saturation_threshold(), 4);
    assert!(!policy.is_saturated(3));
    assert!(policy.is_saturated(4));
    assert!(policy.is_saturated(6));
}

#[test]
fn policy_constructor_enforces_bounded_limits() {
    assert_eq!(
        Port80KeepAlivePolicy::new(0, 3_000, 4),
        Err(HttpError::MalformedRequest)
    );
    assert_eq!(
        Port80KeepAlivePolicy::new(65, 3_000, 4),
        Err(HttpError::MalformedRequest)
    );
    assert_eq!(
        Port80KeepAlivePolicy::new(64, 0, 4),
        Err(HttpError::MalformedRequest)
    );
    assert_eq!(
        Port80KeepAlivePolicy::new(64, 5_001, 4),
        Err(HttpError::MalformedRequest)
    );
    assert_eq!(
        Port80KeepAlivePolicy::new(64, 3_000, 0),
        Err(HttpError::MalformedRequest)
    );
    assert_eq!(
        Port80KeepAlivePolicy::new(64, 3_000, 17),
        Err(HttpError::MalformedRequest)
    );

    let min_ok = Port80KeepAlivePolicy::new(1, 1, 1).expect("min bounds valid");
    assert_eq!(min_ok.max_requests(), 1);
    assert_eq!(min_ok.idle_timeout_ms(), 1);
    assert_eq!(min_ok.idle_timeout_secs(), 0);
    assert_eq!(min_ok.saturation_threshold(), 1);

    let custom = Port80KeepAlivePolicy::new(16, 2_500, 4).expect("custom bounds valid");
    assert_eq!(custom.max_requests(), 16);
    assert_eq!(custom.idle_timeout_ms(), 2_500);
    assert_eq!(custom.idle_timeout_secs(), 2);
}

#[test]
fn http10_vs_http11_defaults_and_connection_header_directives() {
    let cases: &[(&[u8], ConnectionHeader, bool)] = &[
        (
            b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
            ConnectionHeader::Unspecified,
            true,
        ),
        (
            b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\nConnection: close\r\n\r\n",
            ConnectionHeader::Close,
            false,
        ),
        (
            b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\nConnection: CLOSE\r\n\r\n",
            ConnectionHeader::Close,
            false,
        ),
        (
            b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\nConnection: keep-alive\r\n\r\n",
            ConnectionHeader::KeepAlive,
            true,
        ),
        (
            b"GET /status HTTP/1.0\r\nHost: 172.22.1.52\r\n\r\n",
            ConnectionHeader::Unspecified,
            false,
        ),
        (
            b"GET /status HTTP/1.0\r\nHost: 172.22.1.52\r\nConnection: Keep-Alive\r\n\r\n",
            ConnectionHeader::KeepAlive,
            true,
        ),
        (
            b"GET /status HTTP/1.0\r\nHost: 172.22.1.52\r\nConnection: close\r\n\r\n",
            ConnectionHeader::Close,
            false,
        ),
        (
            b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\nConnection: X-Custom, Keep-Alive, Upgrade\r\n\r\n",
            ConnectionHeader::KeepAlive,
            true,
        ),
        (
            b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\nConnection: keep-alive, close\r\n\r\n",
            ConnectionHeader::Close,
            false,
        ),
        (
            b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\nConnection: close, keep-alive\r\n\r\n",
            ConnectionHeader::Close,
            false,
        ),
        (
            b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\nConnection: keep-alive\r\nConnection: close\r\n\r\n",
            ConnectionHeader::Close,
            false,
        ),
        (
            b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\nConnection:   ,  keep-alive , \r\n\r\n",
            ConnectionHeader::KeepAlive,
            true,
        ),
        (
            b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\nConnection:\r\n\r\n",
            ConnectionHeader::Unspecified,
            true,
        ),
    ];

    for (raw, expected_hdr, expected_ka) in cases {
        let req = parse_http_request(raw).expect("valid HTTP request");
        assert_eq!(req.connection, *expected_hdr, "raw={raw:?}");
        assert_eq!(req.client_wants_keep_alive(), *expected_ka, "raw={raw:?}");
        assert_eq!(req.header_len, raw.len());
    }

    // Invalid Connection token syntax must be rejected.
    for bad in [
        b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\nConnection: keep alive\r\n\r\n".as_slice(),
        b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\nConnection: close;x=1\r\n\r\n".as_slice(),
        b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\nConnection: a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q\r\n\r\n".as_slice(),
    ] {
        assert_eq!(
            parse_http_request(bad),
            Err(HttpError::MalformedRequest),
            "bad={bad:?}"
        );
    }
}

#[test]
fn eligible_port80_endpoints_emit_keep_alive_and_decrement_max() {
    let mut server = test_server();
    let mut flash = NoOpFlashStorage;
    let mut resp_buf = [0u8; 4096];
    let mut conn = KeepAliveConnState::EMPTY;
    conn.on_accept(1_000);

    let requests: &[(&[u8], u16)] = &[
        (b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n", 63),
        (b"GET /snapshot HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n", 62),
        (
            b"GET /?action=snapshot HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
            61,
        ),
        (b"GET /control HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n", 60),
        (
            b"POST /control?var=quality&val=14 HTTP/1.1\r\nHost: 172.22.1.52\r\nX-Requested-With: fetch\r\n\r\n",
            59,
        ),
        (
            b"GET /status HTTP/1.0\r\nHost: 172.22.1.52\r\nConnection: keep-alive\r\n\r\n",
            58,
        ),
    ];

    let mut now = 1_010u64;
    for (raw, expected_max) in requests {
        let reply = server
            .handle_raw_request_with_keep_alive(
                ServerPort::Control,
                raw,
                &mut conn,
                default_ctx(1, now),
                &mut resp_buf,
                &mut flash,
            )
            .expect("eligible request succeeds");
        assert_eq!(reply.status_code, 200);
        assert!(reply.keep_alive());
        assert_eq!(
            reply.connection,
            ResponseConnection::KeepAlive {
                timeout_secs: 5,
                max_remaining: *expected_max,
            }
        );

        let view = HttpResponseView::parse(reply.bytes).expect("parse reply");
        assert_eq!(view.status_code, 200);
        assert_eq!(view.connection, Some("keep-alive"));
        let expected_ka = format!("timeout=5, max={expected_max}");
        assert_eq!(view.keep_alive, Some(expected_ka.as_str()));

        assert_eq!(conn.phase(), KeepAlivePhase::SendingKeepAlive);
        now += 15;
        assert_eq!(conn.on_response_flushed(now), Ok(PostTxAction::KeepOpen));
        assert_eq!(conn.phase(), KeepAlivePhase::Idle);
    }

    assert_eq!(conn.requests_served(), 6);
    assert_eq!(conn.remaining_requests(Port80KeepAlivePolicy::DEFAULT), 58);

    // Explicit Connection: close closes cleanly on the same reused socket.
    let close_req = b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\nConnection: close\r\n\r\n";
    let close_reply = server
        .handle_raw_request_with_keep_alive(
            ServerPort::Control,
            close_req,
            &mut conn,
            default_ctx(1, now + 10),
            &mut resp_buf,
            &mut flash,
        )
        .expect("close request succeeds");
    assert_eq!(close_reply.status_code, 200);
    assert!(!close_reply.keep_alive());
    assert_eq!(close_reply.connection, ResponseConnection::Close);
    let view = HttpResponseView::parse(close_reply.bytes).expect("parse close reply");
    assert_eq!(view.connection, Some("close"));
    assert_eq!(view.keep_alive, None);
    assert_eq!(
        conn.on_response_flushed(now + 20),
        Ok(PostTxAction::CloseSocket)
    );
    assert_eq!(conn.phase(), KeepAlivePhase::Closing);
}

#[test]
fn ineligible_routes_errors_ota_port81_and_reboot_force_connection_close() {
    let mut server = test_server();
    let mut flash = NoOpFlashStorage;
    let mut resp_buf = [0u8; 8192];

    let forced_close_cases: &[(ServerPort, &[u8], u16)] = &[
        (
            ServerPort::Control,
            b"GET / HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
            200,
        ),
        (
            ServerPort::Control,
            b"GET /panel HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
            200,
        ),
        (
            ServerPort::Control,
            b"GET /setup HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
            200,
        ),
        (
            ServerPort::Control,
            b"GET /update HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
            200,
        ),
        (
            ServerPort::Control,
            b"GET /stream HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
            307,
        ),
        (
            ServerPort::Control,
            b"GET /nonexistent HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
            404,
        ),
        (
            ServerPort::Control,
            b"GET /control?var=quality&val=999 HTTP/1.1\r\nHost: 172.22.1.52\r\nX-Requested-With: fetch\r\n\r\n",
            400,
        ),
        (
            ServerPort::Control,
            b"GET /control?var=quality&val=12 HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
            405,
        ),
        (
            ServerPort::Control,
            b"POST /control?var=quality&val=12 HTTP/1.1\r\nHost: evil.example\r\n\r\n",
            403,
        ),
        (
            ServerPort::Control,
            b"POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\nContent-Length: 4\r\n\r\ntest",
            401,
        ),
        (
            ServerPort::Control,
            b"GARBAGE_NOT_HTTP\r\n\r\n",
            400,
        ),
        (
            ServerPort::Control,
            b"GET /status HTTP/1.0\r\nHost: 172.22.1.52\r\n\r\n",
            200,
        ),
        (
            ServerPort::Stream,
            b"GET /stream HTTP/1.1\r\nHost: 172.22.1.52:81\r\n\r\n",
            200,
        ),
    ];

    for (port, raw, expected_status) in forced_close_cases {
        let mut conn = KeepAliveConnState::EMPTY;
        conn.on_accept(100);
        let reply = server
            .handle_raw_request_with_keep_alive(
                *port,
                raw,
                &mut conn,
                default_ctx(1, 110),
                &mut resp_buf,
                &mut flash,
            )
            .expect("forced-close case formatted");
        assert_eq!(reply.status_code, *expected_status, "raw={raw:?}");
        assert!(!reply.keep_alive(), "raw={raw:?}");
        assert_eq!(reply.connection, ResponseConnection::Close, "raw={raw:?}");
        let view = HttpResponseView::parse(reply.bytes).expect("parse response");
        assert_eq!(view.connection, Some("close"), "raw={raw:?}");
        assert_eq!(view.keep_alive, None, "raw={raw:?}");
        assert_eq!(conn.on_response_flushed(120), Ok(PostTxAction::CloseSocket));
    }

    // 500 Internal Server Error on eligible /control?save=1 forces Connection: close.
    let mut err_server = test_server();
    let mut fault_flash = FaultFlashStorage;
    let mut err_conn = KeepAliveConnState::EMPTY;
    let err_reply = err_server
        .handle_raw_request_with_keep_alive(
            ServerPort::Control,
            b"POST /control?var=quality&val=14&save=1 HTTP/1.1\r\nHost: 172.22.1.52\r\nOrigin: http://172.22.1.52\r\nX-OTA-Token: keepalive-test-ota-token-2026-xyz\r\nX-Requested-With: fetch\r\n\r\n",
            &mut err_conn,
            default_ctx(1, 200),
            &mut resp_buf,
            &mut fault_flash,
        )
        .expect("500 flash error reply");
    assert_eq!(err_reply.status_code, 500);
    assert!(!err_reply.keep_alive());
    let err_view = HttpResponseView::parse(err_reply.bytes).expect("parse 500");
    assert_eq!(err_view.connection, Some("close"));
    assert_eq!(err_view.keep_alive, None);
    assert_eq!(
        err_conn.on_response_flushed(210),
        Ok(PostTxAction::CloseSocket)
    );

    // 503 stream disabled in TimelapseStill role forces Connection: close.
    let mut tl_server = test_server();
    tl_server
        .control_state
        .apply_role_preset(CameraRole::TimelapseStill);
    let mut tl_conn = KeepAliveConnState::EMPTY;
    let tl_reply = tl_server
        .handle_raw_request_with_keep_alive(
            ServerPort::Control,
            b"GET /stream HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
            &mut tl_conn,
            default_ctx(1, 300),
            &mut resp_buf,
            &mut flash,
        )
        .expect("503 reply");
    assert_eq!(tl_reply.status_code, 503);
    assert!(!tl_reply.keep_alive());

    // Reboot-scheduled state (after OTA completion) forces Connection: close
    // even on eligible /status and zero-copy /snapshot replies.
    let mut reboot_server = test_server();
    let ota_ok = reboot_server
        .complete_ota_session_response(4096, klipper_cam_fw::OtaSlot::Ota1, &mut resp_buf)
        .expect("mark reboot scheduled");
    assert_eq!(
        HttpResponseView::parse(ota_ok)
            .expect("parse ota ok")
            .connection,
        Some("close")
    );
    assert!(reboot_server.is_reboot_scheduled());

    let mut post_ota_conn = KeepAliveConnState::EMPTY;
    let status_reply = reboot_server
        .handle_raw_request_with_keep_alive(
            ServerPort::Control,
            b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
            &mut post_ota_conn,
            default_ctx(1, 500),
            &mut resp_buf,
            &mut flash,
        )
        .expect("post-ota status");
    assert_eq!(status_reply.status_code, 200);
    assert!(!status_reply.keep_alive());
    assert_eq!(
        HttpResponseView::parse(status_reply.bytes)
            .expect("parse status")
            .connection,
        Some("close")
    );

    let snap_req =
        parse_http_request(b"GET /snapshot HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n").expect("parse");
    let mut snap_conn = KeepAliveConnState::EMPTY;
    let snap_hdr = reboot_server
        .write_snapshot_headers_with_keep_alive(
            SYNTHETIC_HD_JFIF_FRAME.len(),
            &snap_req,
            &mut snap_conn,
            default_ctx(1, 510),
            &mut resp_buf,
        )
        .expect("post-ota snapshot headers");
    assert!(!snap_hdr.keep_alive());
    assert!(core::str::from_utf8(snap_hdr.bytes)
        .expect("utf8")
        .contains("Connection: close\r\n"));
}

#[test]
fn bounded_64_request_cap_closes_on_64th_and_rejects_65th() {
    let mut server = test_server();
    let mut flash = NoOpFlashStorage;
    let mut resp_buf = [0u8; 4096];
    let req = parse_http_request(b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n")
        .expect("parse status");
    let mut conn = KeepAliveConnState::EMPTY;
    conn.on_accept(10_000);

    for seq in 1..=PORT80_KEEP_ALIVE_MAX_REQUESTS_LIMIT {
        let now = 10_000 + u64::from(seq) * 10;
        let reply = server
            .handle_request_with_keep_alive(
                ServerPort::Control,
                &req,
                &mut conn,
                default_ctx(1, now),
                &mut resp_buf,
                &mut flash,
            )
            .expect("request within 64 cap");
        let view = HttpResponseView::parse(reply.bytes).expect("parse response");
        assert_eq!(reply.status_code, 200);
        if seq < PORT80_KEEP_ALIVE_MAX_REQUESTS_LIMIT {
            let expected_rem = PORT80_KEEP_ALIVE_MAX_REQUESTS_LIMIT - seq;
            assert!(reply.keep_alive());
            assert_eq!(view.connection, Some("keep-alive"));
            assert_eq!(
                view.keep_alive,
                Some(format!("timeout=5, max={expected_rem}").as_str())
            );
            assert_eq!(
                conn.on_response_flushed(now + 1),
                Ok(PostTxAction::KeepOpen)
            );
        } else {
            assert!(!reply.keep_alive());
            assert_eq!(reply.connection, ResponseConnection::Close);
            assert_eq!(view.connection, Some("close"));
            assert_eq!(view.keep_alive, None);
            assert_eq!(
                conn.on_response_flushed(now + 1),
                Ok(PostTxAction::CloseSocket)
            );
        }
    }

    assert_eq!(conn.requests_served(), 64);
    assert_eq!(conn.phase(), KeepAlivePhase::Closing);
    assert_eq!(
        server.handle_request_with_keep_alive(
            ServerPort::Control,
            &req,
            &mut conn,
            default_ctx(1, 20_000),
            &mut resp_buf,
            &mut flash,
        ),
        Err(HttpError::MalformedRequest)
    );
}

#[test]
fn idle_timeout_and_four_socket_saturation_preemption() {
    let mut server = test_server();
    let mut flash = NoOpFlashStorage;
    let mut resp_buf = [0u8; 4096];
    let req =
        parse_http_request(b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n").expect("parse");

    // Brand-new socket accepted at t=0: timeout fires at exactly 5_000 ms,
    // never preempted before its first request.
    let mut fresh = KeepAliveConnState::EMPTY;
    fresh.on_accept(0);
    assert_eq!(
        fresh.poll_idle(default_ctx(4, 4_999), 0),
        Ok(KeepAliveIdleAction::Wait)
    );
    assert_eq!(
        fresh.poll_idle(default_ctx(4, 5_000), 0),
        Ok(KeepAliveIdleAction::TimeoutClose)
    );

    // Reused socket: unsaturated waits up to 5_000 ms; saturated (>= 4)
    // preempts when idle with 0 buffered RX bytes, but never drops buffered
    // pipelined bytes.
    let mut reused = KeepAliveConnState::EMPTY;
    reused.on_accept(1_000);
    let r1 = server
        .handle_request_with_keep_alive(
            ServerPort::Control,
            &req,
            &mut reused,
            default_ctx(3, 1_050),
            &mut resp_buf,
            &mut flash,
        )
        .expect("serve under threshold");
    assert!(r1.keep_alive());
    assert_eq!(
        reused.on_response_flushed(1_100),
        Ok(PostTxAction::KeepOpen)
    );

    assert_eq!(
        reused.poll_idle(default_ctx(3, 6_099), 0),
        Ok(KeepAliveIdleAction::Wait)
    );
    assert_eq!(
        reused.poll_idle(default_ctx(3, 6_100), 0),
        Ok(KeepAliveIdleAction::TimeoutClose)
    );
    assert_eq!(
        reused.poll_idle(default_ctx(4, 1_500), 0),
        Ok(KeepAliveIdleAction::PreemptClose)
    );
    assert_eq!(
        reused.poll_idle(default_ctx(4, 1_500), 12),
        Ok(KeepAliveIdleAction::Wait)
    );

    // Next response under 4-socket saturation forces Connection: close.
    let r2 = server
        .handle_request_with_keep_alive(
            ServerPort::Control,
            &req,
            &mut reused,
            default_ctx(4, 1_600),
            &mut resp_buf,
            &mut flash,
        )
        .expect("serve saturated");
    assert!(!r2.keep_alive());
    assert_eq!(
        HttpResponseView::parse(r2.bytes).expect("parse").connection,
        Some("close")
    );
    assert_eq!(
        reused.on_response_flushed(1_610),
        Ok(PostTxAction::CloseSocket)
    );

    // Pool-wide victim selection picks oldest idle reused socket with 0 RX bytes.
    let mut pool = [KeepAliveConnState::EMPTY; 6];
    let rx_lens = [0usize, 0, 24, 0, 0, 0];
    pool[0].on_accept(100); // fresh (requests_served == 0) -> never victim
    pool[1].on_accept(200); // reused, idle since 500
    pool[2].on_accept(150); // reused, idle since 300, but rx_lens[2] == 24 -> never victim
    pool[3].on_accept(100); // reused, idle since 400 -> OLDEST eligible victim!
    pool[4].on_accept(100); // SendingKeepAlive -> never victim
    pool[5].on_accept(100); // Closing -> never victim

    for (idx, flush_ms) in [(1usize, 500u64), (2, 300), (3, 400)] {
        let _ = server
            .handle_request_with_keep_alive(
                ServerPort::Control,
                &req,
                &mut pool[idx],
                default_ctx(2, flush_ms - 10),
                &mut resp_buf,
                &mut flash,
            )
            .expect("prime reused slot");
        assert_eq!(
            pool[idx].on_response_flushed(flush_ms),
            Ok(PostTxAction::KeepOpen)
        );
    }
    let _ = server
        .handle_request_with_keep_alive(
            ServerPort::Control,
            &req,
            &mut pool[4],
            default_ctx(2, 350),
            &mut resp_buf,
            &mut flash,
        )
        .expect("slot 4 sending");
    pool[5].mark_closing();

    assert_eq!(
        select_preemption_victim(&pool, &rx_lens, default_ctx(3, 1_000)),
        Ok(None)
    );
    assert_eq!(
        select_preemption_victim(&pool, &rx_lens, default_ctx(4, 1_000)),
        Ok(Some(3))
    );
}

#[test]
fn pipelined_and_partial_requests_frame_and_compact_losslessly() {
    let mut server = test_server();
    let mut flash = NoOpFlashStorage;
    let mut resp_buf = [0u8; 4096];
    let mut conn = KeepAliveConnState::EMPTY;
    conn.on_accept(5_000);

    let req1 = b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n";
    let req2 = b"POST /control HTTP/1.1\r\nHost: 172.22.1.52\r\nContent-Length: 18\r\n\r\nvar=quality&val=17";
    let req3_part1 = b"GET /snapshot HTTP/1.1\r\nHost: 172.";
    let req3_part2 = b"22.1.52\r\nConnection: close\r\n\r\n";

    let mut rx_buf = [0u8; 512];
    let mut filled = 0usize;
    for chunk in [req1.as_slice(), req2.as_slice(), req3_part1.as_slice()] {
        rx_buf[filled..filled + chunk.len()].copy_from_slice(chunk);
        filled += chunk.len();
    }

    // Request 1: GET /status
    let consumed1 = match parse_framed_http_request(&rx_buf[..filled]).expect("frame req1") {
        FramedRequestState::Complete {
            request,
            consumed_len,
            leftover_len,
        } => {
            assert_eq!(request.path, "/status");
            assert!(request.body.is_empty());
            assert_eq!(consumed_len, req1.len());
            assert_eq!(leftover_len, req2.len() + req3_part1.len());
            let r = server
                .handle_request_with_keep_alive(
                    ServerPort::Control,
                    &request,
                    &mut conn,
                    default_ctx(1, 5_010),
                    &mut resp_buf,
                    &mut flash,
                )
                .expect("serve req1");
            assert_eq!(r.status_code, 200);
            assert!(r.keep_alive());
            assert_eq!(conn.on_response_flushed(5_020), Ok(PostTxAction::KeepOpen));
            consumed_len
        }
        other => panic!("expected Complete for req1, got {other:?}"),
    };
    let rem1 = compact_request_buffer(&mut rx_buf, &mut filled, consumed1).expect("compact 1");
    assert_eq!(rem1, req2.len() + req3_part1.len());
    assert_eq!(filled, rem1);

    // Request 2: POST /control with exact 18-byte framed body (does NOT absorb req3_part1).
    let consumed2 = match parse_framed_http_request(&rx_buf[..filled]).expect("frame req2") {
        FramedRequestState::Complete {
            request,
            consumed_len,
            leftover_len,
        } => {
            assert_eq!(request.path, "/control");
            assert_eq!(request.body, b"var=quality&val=17");
            assert_eq!(consumed_len, req2.len());
            assert_eq!(leftover_len, req3_part1.len());
            let r = server
                .handle_request_with_keep_alive(
                    ServerPort::Control,
                    &request,
                    &mut conn,
                    default_ctx(1, 5_030),
                    &mut resp_buf,
                    &mut flash,
                )
                .expect("serve req2");
            assert_eq!(r.status_code, 200);
            assert!(r.keep_alive());
            assert_eq!(server.control_state.quality, 17);
            assert_eq!(conn.on_response_flushed(5_040), Ok(PostTxAction::KeepOpen));
            consumed_len
        }
        other => panic!("expected Complete for req2, got {other:?}"),
    };
    let rem2 = compact_request_buffer(&mut rx_buf, &mut filled, consumed2).expect("compact 2");
    assert_eq!(rem2, req3_part1.len());
    assert_eq!(&rx_buf[..filled], req3_part1);

    // Partial Request 3 returns IncompleteHeaders until remaining bytes arrive.
    assert_eq!(
        parse_framed_http_request(&rx_buf[..filled]),
        Ok(FramedRequestState::IncompleteHeaders)
    );
    rx_buf[filled..filled + req3_part2.len()].copy_from_slice(req3_part2);
    filled += req3_part2.len();

    let consumed3 = match parse_framed_http_request(&rx_buf[..filled]).expect("frame req3") {
        FramedRequestState::Complete {
            request,
            consumed_len,
            leftover_len,
        } => {
            assert_eq!(request.path, "/snapshot");
            assert_eq!(request.connection, ConnectionHeader::Close);
            assert_eq!(leftover_len, 0);
            let r = server
                .handle_request_with_keep_alive(
                    ServerPort::Control,
                    &request,
                    &mut conn,
                    default_ctx(1, 5_050),
                    &mut resp_buf,
                    &mut flash,
                )
                .expect("serve req3");
            assert_eq!(r.status_code, 200);
            assert!(!r.keep_alive());
            assert_eq!(
                conn.on_response_flushed(5_060),
                Ok(PostTxAction::CloseSocket)
            );
            consumed_len
        }
        other => panic!("expected Complete for req3, got {other:?}"),
    };
    let rem3 = compact_request_buffer(&mut rx_buf, &mut filled, consumed3).expect("compact 3");
    assert_eq!(rem3, 0);
    assert_eq!(filled, 0);
}

#[test]
fn zero_copy_snapshot_headers_match_close_and_keep_alive_wire_format() {
    let mut server = test_server();
    let mut close_fast = [0u8; 256];
    let mut close_conn = [0u8; 256];
    let fast_hdr = write_snapshot_headers(28_412, &mut close_fast).expect("fast close hdr");
    let conn_hdr = write_snapshot_headers_with_connection(
        28_412,
        None,
        ResponseConnection::Close,
        &mut close_conn,
    )
    .expect("conn close hdr");
    assert_eq!(fast_hdr, conn_hdr);

    // Keep-Alive zero-copy snapshot headers with default CORS and custom CORS.
    let req =
        parse_http_request(b"GET /snapshot HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n").expect("parse");
    let mut conn = KeepAliveConnState::EMPTY;
    conn.on_accept(100);
    let mut ka_buf = [0u8; 320];
    let reply = server
        .write_snapshot_headers_with_keep_alive(
            28_412,
            &req,
            &mut conn,
            default_ctx(1, 120),
            &mut ka_buf,
        )
        .expect("ka snapshot hdrs");
    assert!(reply.keep_alive());
    let view = HttpResponseView::parse(reply.bytes).expect("parse hdrs");
    assert_eq!(view.status_code, 200);
    assert_eq!(view.content_type, Some("image/jpeg"));
    assert_eq!(view.access_control_allow_origin, Some("*"));
    assert_eq!(view.cache_control, Some("no-store"));
    assert_eq!(view.connection, Some("keep-alive"));
    assert_eq!(view.keep_alive, Some("timeout=5, max=63"));
    assert!(view.headers_raw.contains("Content-Length: 28412"));
    assert_eq!(conn.on_response_flushed(130), Ok(PostTxAction::KeepOpen));

    server
        .set_cors_allow_origin(Some("http://mainsail.local"))
        .expect("valid origin");
    let reply2 = server
        .write_snapshot_headers_with_keep_alive(
            28_412,
            &req,
            &mut conn,
            default_ctx(1, 140),
            &mut ka_buf,
        )
        .expect("ka snapshot custom cors");
    let view2 = HttpResponseView::parse(reply2.bytes).expect("parse hdrs 2");
    assert_eq!(
        view2.access_control_allow_origin,
        Some("http://mainsail.local")
    );
    assert_eq!(view2.connection, Some("keep-alive"));
    assert_eq!(view2.keep_alive, Some("timeout=5, max=62"));

    // Disabled policy forces Connection: close.
    let disabled_ctx = KeepAliveContext::new(Port80KeepAlivePolicy::DISABLED, 1, 200);
    let mut dis_conn = KeepAliveConnState::EMPTY;
    let dis_reply = server
        .write_snapshot_headers_with_keep_alive(
            28_412,
            &req,
            &mut dis_conn,
            disabled_ctx,
            &mut ka_buf,
        )
        .expect("disabled snapshot");
    assert!(!dis_reply.keep_alive());
    assert_eq!(
        HttpResponseView::parse(dis_reply.bytes)
            .expect("parse disabled")
            .connection,
        Some("close")
    );
}

#[test]
fn eligibility_and_connection_header_writer_edge_cases() {
    let status_req =
        parse_http_request(b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n").expect("parse");
    assert!(is_keep_alive_eligible_request(
        ServerPort::Control,
        &status_req
    ));
    assert!(!is_keep_alive_eligible_request(
        ServerPort::Stream,
        &status_req
    ));

    let mut small_buf = [0u8; 10];
    let mut small_writer = SliceWriter::new(&mut small_buf);
    assert_eq!(
        write_connection_header(&mut small_writer, ResponseConnection::Close),
        Err(HttpError::BufferTooSmall)
    );

    let mut hdr_buf = [0u8; 64];
    let mut w = SliceWriter::new(&mut hdr_buf);
    assert_eq!(
        write_connection_header(
            &mut w,
            ResponseConnection::KeepAlive {
                timeout_secs: 3,
                max_remaining: 0,
            }
        ),
        Err(HttpError::MalformedRequest)
    );
    assert_eq!(
        write_connection_header(
            &mut w,
            ResponseConnection::KeepAlive {
                timeout_secs: 6,
                max_remaining: 10,
            }
        ),
        Err(HttpError::MalformedRequest)
    );
    write_connection_header(
        &mut w,
        ResponseConnection::KeepAlive {
            timeout_secs: 5,
            max_remaining: 63,
        },
    )
    .expect("valid keep-alive header");
    assert_eq!(
        w.as_bytes(),
        b"Connection: keep-alive\r\nKeep-Alive: timeout=5, max=63\r\n"
    );

    // SliceWriter fast decimal paths remain exact.
    let mut num_buf = [0u8; 64];
    let mut nw = SliceWriter::new(&mut num_buf);
    nw.write_u32(0).expect("0");
    nw.write_bytes(b",").expect(",");
    nw.write_u32(9).expect("9");
    nw.write_bytes(b",").expect(",");
    nw.write_u32(63).expect("63");
    nw.write_bytes(b",").expect(",");
    nw.write_u64(u64::MAX).expect("u64::MAX");
    assert_eq!(nw.as_bytes(), b"0,9,63,18446744073709551615");
}
