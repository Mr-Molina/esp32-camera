//! Deterministic host baseline benchmarks for the Wi-Fi / camera streaming
//! pipeline (`9bcb6cc` unmodified baseline).
//!
//! Each test prints `METRIC <key>=<value>` lines for before/after comparisons:
//! 1. `bench_spsc_59kb_pinned_snapshot_3socket_baseline`: Models the 3-socket
//!    (2 Port 80 `/snapshot` + 1 Port 81 `/stream`) 59 KB JPEG saturation
//!    workload against `Core1JpegSpsc<32>`, `TripleFrameBuffer`, and the exact
//!    `main.rs:5655-5715` Core 0 SPSC drain policy.
//! 2. `bench_addba_unsent_retry_delay`: Measures the retry delay imposed by
//!    `AddbaBudget::record_try(now, false)` after 4 sent attempts.
//! 3. `bench_roam_ewma_negative_bias`: Measures fixed-point truncation bias and
//!    steady-state `-75 -> -76 dBm` convergence of the `main.rs:6421-6427`
//!    RSSI EWMA formula.

use std::hint::black_box;
use std::time::{Duration, Instant};

use klipper_cam_fw::esp32_cam_ll::find_jpeg_eoi_tail;
use klipper_cam_fw::frame_buffer::PinnedFrameSlot;
use klipper_cam_fw::http::query_has_pair;
use klipper_cam_fw::{
    drain_pass_budget, parse_http_request, smooth_rssi_ewma_x16, verify_jpeg_soi, AddbaBudget,
    ChunkIngestOutcome, Core1JpegSpsc, HttpMethod, HttpResponseView, KlipperCamServer,
    NoOpFlashStorage, ServerPort, SpscFrameAssembler, TripleFrameBuffer, ADDBA_RETRY_MAX_MS,
    ADDBA_RETRY_MIN_MS, JPEG_SPSC_CHUNK_BYTES, SPSC_FLAG_ABORT, SPSC_FLAG_EOF, SPSC_FLAG_SOF,
    SPSC_IDLE_MAX_PASSES,
};

/// Builds a valid `FRAME_BYTES`-byte synthetic JPEG payload containing a single
/// 3-byte SOI + APP0 marker (`0xFF 0xD8 0xFF 0xE0`) at offset 0 and a single
/// EOI (`0xFF 0xD9`) at the tail.
fn make_valid_jpeg_frame(len: usize, tag: u8) -> Vec<u8> {
    let mut buf = vec![0x5Au8; len];
    buf[0] = 0xFF;
    buf[1] = 0xD8;
    buf[2] = 0xFF;
    buf[3] = 0xE0;
    buf[4] = tag & 0x7F;
    buf[len - 2] = 0xFF;
    buf[len - 1] = 0xD9;
    buf
}

/// Exact `main.rs:5600-5645` frame validation and commit helper.
fn commit_spsc_frame_to_triple(
    triple_fb: &mut TripleFrameBuffer<'_>,
    p81_active: bool,
    written_len: usize,
    frames_committed: &mut usize,
) {
    if written_len < 64 {
        return;
    }
    let mut valid_bounds: Option<(usize, usize)> = None;
    {
        let dst = triple_fb.write_slot_mut();
        let soi_window = written_len.min(256);
        if let Some(soi_pos) = verify_jpeg_soi(&dst[..soi_window]) {
            if let Some(eoi_rel) =
                find_jpeg_eoi_tail(&dst[soi_pos..written_len], JPEG_SPSC_CHUNK_BYTES)
            {
                valid_bounds = Some((soi_pos, soi_pos + eoi_rel + 2));
            }
        }
    }
    if let Some((soi_pos, eoi_end)) = valid_bounds {
        let exact_len = eoi_end - soi_pos;
        if exact_len >= 64 {
            if soi_pos > 0 {
                triple_fb.write_slot_mut().copy_within(soi_pos..eoi_end, 0);
            }
            if triple_fb.commit_write_slot(exact_len).is_ok() {
                *frames_committed += 1;
                if !p81_active {
                    let _ = triple_fb.promote_ready_to_active();
                }
            }
        }
    }
}

/// Production `spsc_drain` Core 0 SPSC drain loop matching `main.rs`.
fn drain_core1_spsc_production<const SLOTS: usize>(
    spsc: &Core1JpegSpsc<SLOTS>,
    asm: &mut SpscFrameAssembler,
    triple_fb: &mut TripleFrameBuffer<'_>,
    p81_active: bool,
    frames_committed: &mut usize,
) {
    let drain_batch_chunks: usize = SLOTS / 2;
    let ring_cap = spsc.capacity();
    let pass_limit = drain_pass_budget(
        p81_active,
        spsc.pending_chunks().min(ring_cap),
        ring_cap,
        asm.is_in_frame(),
    )
    .expect("valid drain pass budget")
    .min(SPSC_IDLE_MAX_PASSES);

    for pass in 0..SPSC_IDLE_MAX_PASSES {
        if pass >= pass_limit {
            break;
        }
        let pending_now = spsc.pending_chunks().min(ring_cap);
        let can_drain = asm
            .prepare_pass(triple_fb, pending_now, ring_cap, |fb, written_len| {
                commit_spsc_frame_to_triple(fb, p81_active, written_len, frames_committed);
            })
            .expect("valid prepare_pass");
        if !can_drain {
            break;
        }
        // JUSTIFICATION: Deterministic single-threaded benchmark acts as the
        // sole consumer of the local `Core1JpegSpsc` instance.
        // SAFETY: No concurrent consumer or producer call executes while
        // `pop_batch_with` runs, and the closure never re-enters `spsc`.
        let popped = unsafe {
            spsc.pop_batch_with(drain_batch_chunks, |chunk, flags| {
                let _ = asm
                    .ingest_chunk(triple_fb, chunk, flags, |fb, written_len| {
                        commit_spsc_frame_to_triple(fb, p81_active, written_len, frames_committed);
                    })
                    .expect("valid chunk ingest");
            })
        };
        if popped == 0 {
            break;
        }
    }
}

#[test]
fn bench_spsc_59kb_pinned_snapshot_3socket_baseline() {
    const CORE1_SPSC_SLOTS: usize = 32;
    const SLOT_BYTES: usize = 65_536;
    const FRAME_BYTES: usize = 59_005;
    const CHUNKS_PER_FRAME: usize = FRAME_BYTES.div_ceil(JPEG_SPSC_CHUNK_BYTES);
    const FRAMES_TO_PRODUCE: usize = 20;
    const CORE1_CHUNKS_PER_TICK: usize = 18;
    const FRAME_VSYNC_PERIOD_TICKS: usize = CHUNKS_PER_FRAME.div_ceil(CORE1_CHUNKS_PER_TICK);
    const P80_PIN_HOLD_TICKS: usize = 6;
    const P80_STAGGER_TICKS: usize = 3;
    const P81_PROMOTE_PERIOD_TICKS: usize = 5;
    const DRAIN_TAIL_TICKS: usize = 24;

    assert_eq!(CHUNKS_PER_FRAME, 58);
    assert_eq!(FRAME_VSYNC_PERIOD_TICKS, 4);

    let spsc = Core1JpegSpsc::<CORE1_SPSC_SLOTS>::new();
    assert_eq!(spsc.capacity(), 31);

    let seed_frame = make_valid_jpeg_frame(FRAME_BYTES, 0);
    assert_eq!(verify_jpeg_soi(&seed_frame), Some(0));
    assert_eq!(
        find_jpeg_eoi_tail(&seed_frame, JPEG_SPSC_CHUNK_BYTES),
        Some(FRAME_BYTES - 2)
    );
    let mut slot_a = vec![0u8; SLOT_BYTES];
    let mut slot_b = vec![0u8; SLOT_BYTES];
    let mut slot_c = vec![0u8; SLOT_BYTES];
    let mut triple_fb = TripleFrameBuffer::new(&mut slot_a, &mut slot_b, &mut slot_c, &seed_frame)
        .expect("initialize TripleFrameBuffer");

    // Seed 1 initial valid JPEG frame into `ready_idx` so `has_new_ready()` is
    // true and `pin_latest_snapshot_slot()` immediately pins `ready_idx`.
    triple_fb.write_slot_mut()[..FRAME_BYTES].copy_from_slice(&seed_frame);
    triple_fb
        .commit_write_slot(FRAME_BYTES)
        .expect("seed ready_idx snapshot");
    assert!(triple_fb.has_new_ready());

    let mut asm = SpscFrameAssembler::new();
    let mut p80_pins: [Option<(PinnedFrameSlot, usize)>; 2] = [None, None];
    let p81_active = true;

    let mut ring_full_aborts: usize = 0;
    let mut frames_committed: usize = 0;
    let mut p81_promoted: usize = 0;
    let mut p80_snapshots: usize = 0;

    // Core 1 producer state across 20 frames (each 4 ticks = 18+18+18+4 chunks).
    let mut active_chunk_idx: usize = 0;
    let mut active_frame_aborted = false;
    let mut pushed_any_in_frame = false;
    let mut current_frame = make_valid_jpeg_frame(FRAME_BYTES, 1);

    let total_produce_ticks = FRAMES_TO_PRODUCE * FRAME_VSYNC_PERIOD_TICKS;
    let total_ticks = total_produce_ticks + DRAIN_TAIL_TICKS;

    for tick in 0..total_ticks {
        // 1. Core 1 producer: start a new frame at each VSYNC boundary and push
        //    up to 18 chunks per tick while streaming.
        if tick < total_produce_ticks {
            let frame_slot = tick / FRAME_VSYNC_PERIOD_TICKS;
            if tick % FRAME_VSYNC_PERIOD_TICKS == 0 {
                active_chunk_idx = 0;
                active_frame_aborted = false;
                pushed_any_in_frame = false;
                current_frame = make_valid_jpeg_frame(FRAME_BYTES, ((frame_slot + 1) & 0x7F) as u8);
            }

            if !active_frame_aborted && active_chunk_idx < CHUNKS_PER_FRAME {
                for _ in 0..CORE1_CHUNKS_PER_TICK {
                    if active_chunk_idx >= CHUNKS_PER_FRAME {
                        break;
                    }
                    let start = active_chunk_idx * JPEG_SPSC_CHUNK_BYTES;
                    let end = (start + JPEG_SPSC_CHUNK_BYTES).min(FRAME_BYTES);
                    let mut flags = 0u8;
                    if active_chunk_idx == 0 {
                        flags |= SPSC_FLAG_SOF;
                    }
                    if active_chunk_idx + 1 == CHUNKS_PER_FRAME {
                        flags |= SPSC_FLAG_EOF;
                    }

                    // JUSTIFICATION: Deterministic single-threaded benchmark
                    // acts as the sole producer of `spsc`.
                    // SAFETY: No concurrent producer or consumer call runs
                    // during `push_chunk`, and slice length is <= 1024 bytes.
                    let pushed = unsafe { spsc.push_chunk(&current_frame[start..end], flags) };
                    if pushed {
                        pushed_any_in_frame = true;
                        active_chunk_idx += 1;
                        if active_chunk_idx == CHUNKS_PER_FRAME {
                            spsc.record_frame_pushed();
                        }
                    } else {
                        ring_full_aborts += 1;
                        active_frame_aborted = true;
                        spsc.record_frame_dropped();
                        if pushed_any_in_frame {
                            // JUSTIFICATION: Emit abort marker matching
                            // `main.rs:4164` when a partial frame overflows.
                            // SAFETY: Sole producer, empty slice is <= 1024 B.
                            let _ = unsafe { spsc.push_chunk(&[], SPSC_FLAG_ABORT) };
                        }
                        break;
                    }
                }
            }
        }

        // 2. Port 80 `/snapshot` clients: decrement active 6-tick pins and
        //    release completed transfers; alternate clients every 3 ticks while
        //    saturation traffic is active.
        for slot in &mut p80_pins {
            if let Some((_, remaining)) = slot.as_mut() {
                *remaining = remaining.saturating_sub(1);
                if *remaining == 0 {
                    if let Some((tok, _)) = slot.take() {
                        triple_fb.unpin_slot(tok);
                        p80_snapshots += 1;
                    }
                }
            }
        }
        if tick < total_produce_ticks && tick % P80_STAGGER_TICKS == 0 {
            let client_idx = (tick / P80_STAGGER_TICKS) % 2;
            if p80_pins[client_idx].is_none() {
                let tok = triple_fb.pin_latest_snapshot_slot();
                assert_eq!(tok.len(), FRAME_BYTES);
                p80_pins[client_idx] = Some((tok, P80_PIN_HOLD_TICKS));
            }
        }

        // 3. Port 81 `/stream` client: promote ready frame every 5 ticks when
        //    a newer committed frame is waiting.
        if tick > 0
            && tick % P81_PROMOTE_PERIOD_TICKS == 0
            && triple_fb.has_new_ready()
            && triple_fb.promote_ready_to_active()
        {
            p81_promoted += 1;
        }

        // 4. Core 0 SPSC drain using the production `spsc_drain` policy.
        drain_core1_spsc_production(
            &spsc,
            &mut asm,
            &mut triple_fb,
            p81_active,
            &mut frames_committed,
        );
    }

    // Release any remaining snapshot pins cleanly.
    for slot in &mut p80_pins {
        if let Some((tok, _)) = slot.take() {
            triple_fb.unpin_slot(tok);
            p80_snapshots += 1;
        }
    }

    println!("METRIC spsc_59kb_ring_full_aborts={ring_full_aborts}");
    println!("METRIC spsc_59kb_frames_committed={frames_committed}");
    println!("METRIC spsc_59kb_p81_promoted={p81_promoted}");
    println!("METRIC spsc_59kb_p80_snapshots={p80_snapshots}");

    assert_eq!(
        usize::try_from(spsc.frames_pushed() + spsc.frames_dropped())
            .expect("frame counts fit usize"),
        FRAMES_TO_PRODUCE
    );
    assert!(p80_snapshots > 0);
}

#[test]
fn bench_addba_unsent_retry_delay() {
    let mut budget = AddbaBudget::new();
    let mut now = ADDBA_RETRY_MIN_MS;

    // Record 4 sent attempts: spacing progresses 500 -> 1000 -> 2000 -> 4000 ms.
    let expected_steps_ms = [500u64, 1_000, 2_000, 4_000];
    for step_ms in expected_steps_ms {
        assert!(
            budget.may_negotiate(now, false, false),
            "attempt at now={now} should be permitted"
        );
        budget.record_try(now, true);
        now += step_ms;
    }

    // At +4000 ms after attempt 4, negotiation is permitted; simulate a
    // transient TX queue full failure (`sent = false`).
    assert!(budget.may_negotiate(now, false, false));
    budget.record_try(now, false);

    let wait_ms = (1..=ADDBA_RETRY_MAX_MS)
        .find(|&dt| budget.may_negotiate(now + dt, false, false))
        .expect("AddbaBudget must permit retry within ADDBA_RETRY_MAX_MS");

    println!("METRIC addba_unsent_wait_ms={wait_ms}");
    assert!(wait_ms <= ADDBA_RETRY_MAX_MS);
}

/// Production `ap_select::smooth_rssi_ewma_x16` RSSI EWMA update step.
fn roam_ewma_step_production(ewma_x16: &mut Option<i16>, rssi_dbm: i8) -> i8 {
    let (next_x16, rounded) = smooth_rssi_ewma_x16(*ewma_x16, rssi_dbm);
    *ewma_x16 = Some(next_x16);
    rounded
}

#[test]
fn bench_roam_ewma_negative_bias() {
    const SAMPLE_COUNT: usize = 40;

    // 1. Alternating -75 and -76 dBm across 40 samples (true mean = -75.50 dBm).
    let mut alt_ewma_x16: Option<i16> = None;
    let mut sum_raw: i32 = 0;
    let mut sum_smooth: i32 = 0;
    for idx in 0..SAMPLE_COUNT {
        let rssi: i8 = if idx % 2 == 0 { -75 } else { -76 };
        sum_raw += i32::from(rssi);
        let r_smooth = roam_ewma_step_production(&mut alt_ewma_x16, rssi);
        sum_smooth += i32::from(r_smooth);
    }
    let true_mean_x100 = (sum_raw * 100) / (SAMPLE_COUNT as i32);
    let smooth_mean_x100 = (sum_smooth * 100) / (SAMPLE_COUNT as i32);
    assert_eq!(true_mean_x100, -7_550);
    let trunc_error_x100 = (smooth_mean_x100 - true_mean_x100).abs();

    // 2. Constant -76 dBm starting from -75 dBm: tests exact convergence when
    //    RSSI drops by 1 dB.
    let mut steady_ewma_x16: Option<i16> = None;
    let _ = roam_ewma_step_production(&mut steady_ewma_x16, -75);
    let mut steady_neg76_out = -75i8;
    for _ in 0..SAMPLE_COUNT {
        steady_neg76_out = roam_ewma_step_production(&mut steady_ewma_x16, -76);
    }

    println!("METRIC roam_ewma_steady_neg76_out={steady_neg76_out}");
    println!("METRIC roam_ewma_trunc_error_x100={trunc_error_x100}");

    assert!((-76..=-75).contains(&steady_neg76_out));
    assert!(trunc_error_x100 >= 0);
}

/// Fast O(1) HTTP status-code extraction from the `HTTP/1.x NNN` prefix without
/// re-parsing serialized response headers.
fn parse_status_code_prefix(resp: &[u8]) -> Option<u16> {
    if resp.len() < 12 {
        return None;
    }
    let (d0, d1, d2) = (resp[9], resp[10], resp[11]);
    if (b'1'..=b'5').contains(&d0) && d1.is_ascii_digit() && d2.is_ascii_digit() {
        Some(u16::from(d0 - b'0') * 100 + u16::from(d1 - b'0') * 10 + u16::from(d2 - b'0'))
    } else {
        None
    }
}

/// Executes the unmodified `130fcc5` `main.rs` Port 80 dispatch pattern:
/// 2x `parse_http_request` + `handle_raw_request_with_flash` (3rd parse) +
/// `HttpResponseView::parse` for status extraction.
fn dispatch_p80_3x_parse<'b>(
    server: &mut KlipperCamServer<'_>,
    raw_req: &[u8],
    resp_buf: &'b mut [u8],
    flash: &mut NoOpFlashStorage,
) -> (u16, &'b [u8]) {
    // Parse 1 (`main.rs:7186-7306`): OTA / Content-Length pre-check.
    if let Ok(parsed) = parse_http_request(raw_req) {
        let is_update_post = parsed.method == HttpMethod::Post && parsed.path == "/update";
        let needed_body = match parsed.content_length {
            Some(cl) if cl > 0 => cl,
            _ => 0,
        };
        let hdr_bytes = raw_req.len().saturating_sub(parsed.body.len());
        let total_needed = hdr_bytes.saturating_add(needed_body);
        let _ = black_box((is_update_post, total_needed));
    }

    // Parse 2 (`main.rs:7451-7476`): completeness, flash-pause, and route flags.
    if let Ok(parsed) = parse_http_request(raw_req) {
        let needed_body = match parsed.content_length {
            Some(cl) if cl > 0 => cl,
            _ => 0,
        };
        let req_complete = parsed.body.len() >= needed_body;
        let flash_needs_pause = server.request_needs_core1_flash_pause(&parsed);
        let is_snapshot_req = parsed.method == HttpMethod::Get
            && (parsed.path == "/snapshot"
                || (parsed.path == "/"
                    && parsed
                        .query
                        .is_some_and(|q| query_has_pair(q, "action=snapshot"))));
        let is_status_req = parsed.method == HttpMethod::Get && parsed.path == "/status";
        let _ = black_box((
            req_complete,
            flash_needs_pause,
            is_snapshot_req,
            is_status_req,
        ));
    }

    // Parse 3 (`main.rs:7610-7618`): `handle_raw_request_with_flash` re-parses.
    let resp = server
        .handle_raw_request_with_flash(ServerPort::Control, raw_req, resp_buf, flash)
        .expect("handle_raw_request_with_flash");

    // Parse 4 (`main.rs:7623-7628`): `HttpResponseView::parse` extracts status.
    let view = HttpResponseView::parse(resp).expect("HttpResponseView::parse");
    (view.status_code, resp)
}

/// Executes the single-parse Port 80 dispatch pattern:
/// 1x `parse_http_request` + `handle_request_with_flash` + O(1) status prefix.
fn dispatch_p80_1x_parse<'b>(
    server: &mut KlipperCamServer<'_>,
    raw_req: &[u8],
    resp_buf: &'b mut [u8],
    flash: &mut NoOpFlashStorage,
) -> (u16, &'b [u8]) {
    let parsed = parse_http_request(raw_req).expect("parse_http_request");
    let is_update_post = parsed.method == HttpMethod::Post && parsed.path == "/update";
    let needed_body = match parsed.content_length {
        Some(cl) if cl > 0 => cl,
        _ => 0,
    };
    let hdr_bytes = raw_req.len().saturating_sub(parsed.body.len());
    let total_needed = hdr_bytes.saturating_add(needed_body);
    let req_complete = parsed.body.len() >= needed_body;
    let flash_needs_pause = server.request_needs_core1_flash_pause(&parsed);
    let is_snapshot_req = parsed.method == HttpMethod::Get
        && (parsed.path == "/snapshot"
            || (parsed.path == "/"
                && parsed
                    .query
                    .is_some_and(|q| query_has_pair(q, "action=snapshot"))));
    let is_status_req = parsed.method == HttpMethod::Get && parsed.path == "/status";
    let _ = black_box((
        is_update_post,
        total_needed,
        req_complete,
        flash_needs_pause,
        is_snapshot_req,
        is_status_req,
    ));

    let resp = server
        .handle_request_with_flash(ServerPort::Control, &parsed, resp_buf, flash)
        .expect("handle_request_with_flash");
    let status = parse_status_code_prefix(resp).expect("valid HTTP status prefix");
    (status, resp)
}

#[test]
fn bench_http_p80_dispatch_parse_overhead() {
    const REQUEST_COUNT: usize = 10_000;
    const RESP_BUF_BYTES: usize = 4_096;
    const REQ_STATUS: &[u8] = b"GET /status HTTP/1.1\r\n\
Host: 127.0.0.1\r\n\
User-Agent: Moonraker/0.9\r\n\
Accept: application/json\r\n\
Connection: close\r\n\r\n";
    const REQ_CONTROL: &[u8] = b"GET /control?var=quality&val=12 HTTP/1.1\r\n\
Host: 127.0.0.1\r\n\
X-Requested-With: XMLHttpRequest\r\n\
User-Agent: Moonraker/0.9\r\n\
Accept: application/json\r\n\
Connection: close\r\n\r\n";

    let reqs = [REQ_STATUS, REQ_CONTROL];

    // Pre-check: verify byte-for-byte response equality and identical 200 status
    // codes for both endpoints before timing.
    {
        let mut srv_3x = KlipperCamServer::new_default();
        let mut srv_1x = KlipperCamServer::new_default();
        let mut flash_3x = NoOpFlashStorage;
        let mut flash_1x = NoOpFlashStorage;
        let mut buf_3x = [0u8; RESP_BUF_BYTES];
        let mut buf_1x = [0u8; RESP_BUF_BYTES];

        for raw_req in reqs {
            let (st_3x, resp_3x) =
                dispatch_p80_3x_parse(&mut srv_3x, raw_req, &mut buf_3x, &mut flash_3x);
            let (st_1x, resp_1x) =
                dispatch_p80_1x_parse(&mut srv_1x, raw_req, &mut buf_1x, &mut flash_1x);
            assert_eq!(st_3x, 200);
            assert_eq!(st_1x, st_3x);
            assert_eq!(resp_1x, resp_3x);
        }
    }

    // 1. Measure 3x-parse + `HttpResponseView::parse` (`130fcc5` `main.rs`).
    let mut srv_3x = KlipperCamServer::new_default();
    let mut flash_3x = NoOpFlashStorage;
    let mut buf_3x = [0u8; RESP_BUF_BYTES];
    let mut total_bytes_3x: usize = 0;
    let mut status_sum_3x: usize = 0;
    let mut last_len_3x: usize = 0;

    let t0_3x = Instant::now();
    for idx in 0..REQUEST_COUNT {
        let raw_req = black_box(reqs[idx & 1]);
        let (status, resp) =
            dispatch_p80_3x_parse(&mut srv_3x, raw_req, &mut buf_3x, &mut flash_3x);
        last_len_3x = black_box(resp.len());
        total_bytes_3x += last_len_3x;
        status_sum_3x += usize::from(black_box(status));
    }
    let elapsed_3x = t0_3x.elapsed();

    // 2. Measure single-parse `parse_http_request` + `handle_request_with_flash`.
    let mut srv_1x = KlipperCamServer::new_default();
    let mut flash_1x = NoOpFlashStorage;
    let mut buf_1x = [0u8; RESP_BUF_BYTES];
    let mut total_bytes_1x: usize = 0;
    let mut status_sum_1x: usize = 0;
    let mut last_len_1x: usize = 0;

    let t0_1x = Instant::now();
    for idx in 0..REQUEST_COUNT {
        let raw_req = black_box(reqs[idx & 1]);
        let (status, resp) =
            dispatch_p80_1x_parse(&mut srv_1x, raw_req, &mut buf_1x, &mut flash_1x);
        last_len_1x = black_box(resp.len());
        total_bytes_1x += last_len_1x;
        status_sum_1x += usize::from(black_box(status));
    }
    let elapsed_1x = t0_1x.elapsed();

    assert_eq!(status_sum_3x, REQUEST_COUNT * 200);
    assert_eq!(status_sum_1x, status_sum_3x);
    assert_eq!(total_bytes_1x, total_bytes_3x);
    assert_eq!(last_len_1x, last_len_3x);
    assert_eq!(&buf_1x[..last_len_1x], &buf_3x[..last_len_3x]);

    let reqs_f64 = f64::from(u32::try_from(REQUEST_COUNT).expect("REQUEST_COUNT fits u32"));
    let ns_per_req_3x = (elapsed_3x.as_secs_f64() * 1e9) / reqs_f64;
    let ns_per_req_1x = (elapsed_1x.as_secs_f64() * 1e9) / reqs_f64;

    println!("METRIC http_p80_3x_parse_ns_per_req={ns_per_req_3x:.2}");
    println!("METRIC http_p80_1x_parse_ns_per_req={ns_per_req_1x:.2}");
}

/// Builds a valid `len`-byte synthetic JPEG whose interior payload bytes depend
/// on both chunk offset and `variant` so slot reuse cannot mask stale bytes.
fn make_tagged_60kb_jpeg(len: usize, variant: u8) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    for (idx, byte) in buf.iter_mut().enumerate() {
        let chunk_tag = ((idx >> 10) as u8).wrapping_mul(17);
        let var_tag = variant.wrapping_mul(53);
        *byte = chunk_tag.wrapping_add(var_tag).wrapping_add(idx as u8) & 0x7F;
    }
    buf[0] = 0xFF;
    buf[1] = 0xD8;
    buf[2] = 0xFF;
    buf[3] = 0xE0;
    buf[4] = variant & 0x7F;
    buf[len - 2] = 0xFF;
    buf[len - 1] = 0xD9;
    buf
}

#[test]
fn bench_spsc_idle_poll_and_60kb_assembly() {
    const IDLE_TICKS: usize = 100_000;
    const FRAMES: usize = 1_000;
    const CHUNKS_PER_FRAME: usize = 60;
    const FRAME_BYTES: usize = CHUNKS_PER_FRAME * JPEG_SPSC_CHUNK_BYTES;
    const SLOT_BYTES: usize = 65_536;
    const RING_CAP: usize = 31;

    assert_eq!(FRAME_BYTES, 61_440);

    let seed_frame = make_tagged_60kb_jpeg(FRAME_BYTES, 0);
    let frames = [
        make_tagged_60kb_jpeg(FRAME_BYTES, 1),
        make_tagged_60kb_jpeg(FRAME_BYTES, 2),
        make_tagged_60kb_jpeg(FRAME_BYTES, 3),
        make_tagged_60kb_jpeg(FRAME_BYTES, 4),
    ];

    let mut slot_a = vec![0u8; SLOT_BYTES];
    let mut slot_b = vec![0u8; SLOT_BYTES];
    let mut slot_c = vec![0u8; SLOT_BYTES];
    let mut triple_fb = TripleFrameBuffer::new(&mut slot_a, &mut slot_b, &mut slot_c, &seed_frame)
        .expect("initialize TripleFrameBuffer");
    let mut asm = SpscFrameAssembler::new();

    // (a) 100,000 idle ticks (`pending_chunks == 0`, no deferred commit).
    let mut idle_can_drain_count: usize = 0;
    let mut idle_pass_sum: usize = 0;
    let mut idle_commits: usize = 0;
    let t0_idle = Instant::now();
    for _ in 0..IDLE_TICKS {
        let pending = black_box(0usize);
        let ring_cap = black_box(RING_CAP);
        let pass_limit = drain_pass_budget(black_box(true), pending, ring_cap, asm.is_in_frame())
            .expect("valid idle drain_pass_budget");
        let can_drain = asm
            .prepare_pass(&mut triple_fb, pending, ring_cap, |fb, n| {
                let _ = fb.commit_write_slot(n);
                idle_commits += 1;
            })
            .expect("valid idle prepare_pass");
        idle_pass_sum += black_box(pass_limit);
        idle_can_drain_count += usize::from(black_box(can_drain));
    }
    let elapsed_idle = t0_idle.elapsed();

    assert_eq!(idle_commits, 0);
    assert!(idle_can_drain_count <= IDLE_TICKS);
    assert!(idle_pass_sum <= IDLE_TICKS * SPSC_IDLE_MAX_PASSES);

    let idle_ticks_f64 = f64::from(u32::try_from(IDLE_TICKS).expect("IDLE_TICKS fits u32"));
    let idle_poll_ns = (elapsed_idle.as_secs_f64() * 1e9) / idle_ticks_f64;

    // (b) 1,000 complete 60 KiB frames (60 x 1,024 B: SOF -> 58 middle -> EOF).
    let mut frames_committed: usize = 0;
    let mut asm_elapsed = Duration::ZERO;
    for frame_idx in 0..FRAMES {
        let frame = &frames[frame_idx % frames.len()];
        let t0_frame = Instant::now();
        let can_drain = asm
            .prepare_pass(
                &mut triple_fb,
                black_box(RING_CAP),
                black_box(RING_CAP),
                |fb, n| {
                    fb.commit_write_slot(n).expect("commit deferred frame");
                    frames_committed += 1;
                },
            )
            .expect("prepare_pass before 60 KiB frame");
        assert!(can_drain);

        for chunk_idx in 0..CHUNKS_PER_FRAME {
            let start = chunk_idx * JPEG_SPSC_CHUNK_BYTES;
            let chunk = black_box(&frame[start..start + JPEG_SPSC_CHUNK_BYTES]);
            let flags = if chunk_idx == 0 {
                SPSC_FLAG_SOF
            } else if chunk_idx + 1 == CHUNKS_PER_FRAME {
                SPSC_FLAG_EOF
            } else {
                0
            };
            let outcome = asm
                .ingest_chunk(&mut triple_fb, chunk, flags, |fb, written_len| {
                    assert_eq!(written_len, FRAME_BYTES);
                    fb.commit_write_slot(written_len)
                        .expect("commit assembled 60 KiB frame");
                    frames_committed += 1;
                })
                .expect("ingest 1 KiB chunk");
            if chunk_idx + 1 == CHUNKS_PER_FRAME {
                assert_eq!(
                    black_box(outcome),
                    ChunkIngestOutcome::Committed(FRAME_BYTES)
                );
            } else {
                assert_eq!(black_box(outcome), ChunkIngestOutcome::Accumulated);
            }
        }
        asm_elapsed += t0_frame.elapsed();

        let committed = triple_fb.latest_snapshot_frame();
        assert_eq!(committed.len(), FRAME_BYTES);
        assert_eq!(committed, frame.as_slice());
    }

    assert_eq!(frames_committed, FRAMES);
    assert!(!asm.is_in_frame());
    assert_eq!(asm.deferred_overwrites(), 0);

    let frames_f64 = f64::from(u32::try_from(FRAMES).expect("FRAMES fits u32"));
    let asm_ns_per_frame = (asm_elapsed.as_secs_f64() * 1e9) / frames_f64;

    println!("METRIC spsc_idle_poll_ns={idle_poll_ns:.2}");
    println!("METRIC spsc_60kb_asm_ns_per_frame={asm_ns_per_frame:.2}");
}

#[test]
fn bench_http_status_and_control_json_single_pass() {
    const ITERS: usize = 10_000;
    const RESP_BUF_BYTES: usize = 4_096;
    const REQ_STATUS: &[u8] =
        b"GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    const REQ_CONTROL: &[u8] = b"GET /control?var=quality&val=12 HTTP/1.1\r\n\
Host: 127.0.0.1\r\n\
X-Requested-With: XMLHttpRequest\r\n\
Connection: close\r\n\r\n";

    let mut server = KlipperCamServer::new_default();
    server.set_telemetry(1_234_567, 81_920, 1_283_064, -65);
    let mut flash = NoOpFlashStorage;
    let mut buf = [0u8; RESP_BUF_BYTES];

    let parsed_status = parse_http_request(REQ_STATUS).expect("parse status req");
    let parsed_control = parse_http_request(REQ_CONTROL).expect("parse control req");

    // Pre-check validity and exact Content-Length match on both endpoints.
    for parsed in [&parsed_status, &parsed_control] {
        let resp = server
            .handle_request_with_flash(ServerPort::Control, parsed, &mut buf, &mut flash)
            .expect("precheck handle_request_with_flash");
        let view = HttpResponseView::parse(resp).expect("HttpResponseView::parse");
        assert_eq!(view.status_code, 200);
        let expected_cl = format!("Content-Length: {}", view.body.len());
        assert!(
            view.headers_raw.contains(&expected_cl),
            "missing exact {expected_cl} in headers"
        );
        assert!(view.body.starts_with(b"{"));
        assert!(view.body.ends_with(b"}\n") || view.body.ends_with(b"}"));
    }

    let mut status_bytes = 0usize;
    let t0 = Instant::now();
    for _ in 0..ITERS {
        let resp = server
            .handle_request_with_flash(
                ServerPort::Control,
                black_box(&parsed_status),
                &mut buf,
                &mut flash,
            )
            .expect("timed status");
        status_bytes += black_box(resp.len());
    }
    let status_ns = (t0.elapsed().as_secs_f64() * 1e9) / (ITERS as f64);

    let mut control_bytes = 0usize;
    let t1 = Instant::now();
    for _ in 0..ITERS {
        let resp = server
            .handle_request_with_flash(
                ServerPort::Control,
                black_box(&parsed_control),
                &mut buf,
                &mut flash,
            )
            .expect("timed control");
        control_bytes += black_box(resp.len());
    }
    let control_ns = (t1.elapsed().as_secs_f64() * 1e9) / (ITERS as f64);

    assert!(status_bytes >= ITERS * 1_000);
    assert!(control_bytes >= ITERS * 100);
    println!("METRIC http_status_json_ns_per_req={status_ns:.2}");
    println!("METRIC http_control_json_ns_per_req={control_ns:.2}");
}
