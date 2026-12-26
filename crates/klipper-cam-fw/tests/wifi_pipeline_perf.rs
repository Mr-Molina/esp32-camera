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

use klipper_cam_fw::esp32_cam_ll::find_jpeg_eoi_tail;
use klipper_cam_fw::frame_buffer::PinnedFrameSlot;
use klipper_cam_fw::{
    drain_pass_budget, smooth_rssi_ewma_x16, verify_jpeg_soi, AddbaBudget, Core1JpegSpsc,
    SpscFrameAssembler, TripleFrameBuffer, ADDBA_RETRY_MAX_MS, ADDBA_RETRY_MIN_MS,
    JPEG_SPSC_CHUNK_BYTES, SPSC_FLAG_ABORT, SPSC_FLAG_EOF, SPSC_FLAG_SOF, SPSC_IDLE_MAX_PASSES,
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
