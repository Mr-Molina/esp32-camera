//! Pure-Rust deterministic baseline performance benchmarks and regression tests
//! for `esp32-cam-wifi-mac`.

use core::hint::black_box;
use core::mem::MaybeUninit;
use core::pin::Pin;
use std::sync::Mutex;
use std::time::Instant as StdInstant;

use esp32_cam_wifi_mac::ba_reorder::{BaInsertResult, RxBaSession, BA_STALL_TIMEOUT_MS};
use esp32_cam_wifi_mac::dma_ring::RxPop;
use esp32_cam_wifi_mac::frames_80211::{rx_80211_data_to_eth_ext, RxDataContext, RxDataOutcome};
use esp32_cam_wifi_mac::irq::IsrRawRxQueue;
use esp32_cam_wifi_mac::phy_bridge::host_mock_reset;
use esp32_cam_wifi_mac::phy_bridge::host_mock_set_phy_enabled;
use esp32_cam_wifi_mac::phy_bridge::host_mock_snapshot;
use esp32_cam_wifi_mac::rate_ctrl::estimate_tx_duration_us;
use esp32_cam_wifi_mac::regs::EdcaParams;
use esp32_cam_wifi_mac::regs::HwTxSlot;
use esp32_cam_wifi_mac::regs::RX_NEXT_DSCR_REG;
use esp32_cam_wifi_mac::tx_adapt::BurstOutcome;
use esp32_cam_wifi_mac::tx_adapt::BurstRatePolicy;
use esp32_cam_wifi_mac::tx_adapt::RtsPolicy;
use esp32_cam_wifi_mac::tx_adapt::TxAdapt;
use esp32_cam_wifi_mac::Esp32Chip;
use esp32_cam_wifi_mac::MockWifiMmioBus;
use esp32_cam_wifi_mac::StaConnectConfig;
use esp32_cam_wifi_mac::StaError;
use esp32_cam_wifi_mac::StaMacCore;
use esp32_cam_wifi_mac::StaState;
use esp32_cam_wifi_mac::StaTxSink;
use esp32_cam_wifi_mac::TxBaSession;
use esp32_cam_wifi_mac::WifiController;
use esp32_cam_wifi_mac::WifiPhyRate;
use esp32_cam_wifi_mac::WifiRxCtrl;
use esp32_cam_wifi_mac::WifiRxRing;
use esp32_cam_wifi_mac::WIFI_IRQ_NOTIFY;
use esp32_cam_wpa2::crypto::ccm::ccmp_encrypt_mpdu_split;
use smoltcp::phy::Device;
use smoltcp::phy::TxToken;
use smoltcp::time::Instant as SmolInstant;

const STA_MAC: [u8; 6] = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
const AP_BSSID: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
const AP_CHANNEL: u8 = 6;
const SSID: &[u8] = b"KlipperCam";

static HOST_MOCK_TEST_LOCK: Mutex<()> = Mutex::new(());

/// Deterministic xorshift64* PRNG for repeatable RF and packet-drop simulations.
struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    const fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Returns `true` with probability `percent / 100`.
    fn roll_pct(&mut self, percent: u32) -> bool {
        if percent == 0 {
            return false;
        }
        if percent >= 100 {
            return true;
        }
        ((self.next_u64() >> 32) % 100) < u64::from(percent)
    }
}

fn build_open_beacon_or_probe_resp(
    is_probe_resp: bool,
    da: [u8; 6],
    bssid: [u8; 6],
    ssid: &[u8],
    ch: u8,
    seq: u16,
) -> ([u8; 128], usize) {
    let mut buf = [0u8; 128];
    buf[0] = if is_probe_resp { 0x50 } else { 0x80 };
    buf[1] = 0x00;
    buf[4..10].copy_from_slice(&da);
    buf[10..16].copy_from_slice(&bssid);
    buf[16..22].copy_from_slice(&bssid);
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    buf[32] = 0x64;
    buf[34] = 0x01; // ESS, no Privacy (Open network)
    buf[35] = 0x04; // Short Slot Time
    let mut pos = 36;
    buf[pos] = 0x00;
    buf[pos + 1] = ssid.len() as u8;
    buf[pos + 2..pos + 2 + ssid.len()].copy_from_slice(ssid);
    pos += 2 + ssid.len();
    buf[pos] = 0x01; // Supported Rates IE
    buf[pos + 1] = 4;
    buf[pos + 2..pos + 6].copy_from_slice(&[0x82, 0x84, 0x8B, 0x96]);
    pos += 6;
    buf[pos] = 0x03; // DS Parameter Set IE
    buf[pos + 1] = 0x01;
    buf[pos + 2] = ch;
    pos += 3;
    (buf, pos)
}

fn build_auth_resp(bssid: [u8; 6], sta: [u8; 6], seq: u16) -> [u8; 30] {
    let mut buf = [0u8; 30];
    buf[0] = 0xB0;
    buf[4..10].copy_from_slice(&sta);
    buf[10..16].copy_from_slice(&bssid);
    buf[16..22].copy_from_slice(&bssid);
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    buf[26] = 0x02;
    buf
}

fn build_assoc_resp(bssid: [u8; 6], sta: [u8; 6], aid: u16, seq: u16) -> [u8; 30] {
    let mut buf = [0u8; 30];
    buf[0] = 0x10;
    buf[4..10].copy_from_slice(&sta);
    buf[10..16].copy_from_slice(&bssid);
    buf[16..22].copy_from_slice(&bssid);
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    buf[24] = 0x01;
    buf[25] = 0x04;
    buf[28..30].copy_from_slice(&(aid | 0xC000).to_le_bytes());
    buf
}

fn build_deauth(bssid: [u8; 6], sta: [u8; 6], reason: u16, seq: u16) -> [u8; 26] {
    let mut buf = [0u8; 26];
    buf[0] = 0xC0;
    buf[4..10].copy_from_slice(&sta);
    buf[10..16].copy_from_slice(&bssid);
    buf[16..22].copy_from_slice(&bssid);
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    buf[24..26].copy_from_slice(&reason.to_le_bytes());
    buf
}

#[test]
fn bench_rx_ring_empty_peek() {
    let mut slot = Box::new(MaybeUninit::<WifiRxRing<16, 1600>>::uninit());
    let ring = WifiRxRing::<16, 1600>::init_in_place(&mut slot);

    // JUSTIFICATION: Heap-allocated WifiRxRing remains pinned at a fixed address
    // for the test lifetime and has no hardware DMA attached on host.
    // SAFETY: `ring` is backed by a `Box` that is never moved before drop, and
    // no asynchronous DMA writes occur in this host benchmark.
    unsafe { Pin::new_unchecked(&mut *ring).arm_ring_pinned() }.expect("arm_ring_pinned");

    // Warm up caches and branch predictors.
    let mut warmup_empty = 0u64;
    for _ in 0..10_000u64 {
        if matches!(black_box(ring.peek_received()), RxPop::Empty) {
            warmup_empty += 1;
        }
    }
    assert_eq!(warmup_empty, 10_000);

    const ITERS: u64 = 200_000;
    let start = StdInstant::now();
    let mut empty_count = 0u64;
    for _ in 0..ITERS {
        if matches!(black_box(ring.peek_received()), RxPop::Empty) {
            empty_count += 1;
        }
    }
    let elapsed = start.elapsed();
    assert_eq!(empty_count, ITERS);

    let ns_per_iter = (elapsed.as_secs_f64() * 1e9) / (ITERS as f64);
    println!("METRIC rx_empty_peek_ns_per_iter={ns_per_iter:.2}");
}

#[test]
fn bench_false_rx_service_on_deferred_reload() {
    let _guard = HOST_MOCK_TEST_LOCK
        .lock()
        .expect("host mock lock not poisoned");
    host_mock_reset();
    host_mock_set_phy_enabled(true);

    let mut bus = MockWifiMmioBus::new();
    bus.auto_init_3d24 = true;
    bus.auto_tx_done = true;

    let mut slot = Box::new(MaybeUninit::<WifiController<Esp32Chip, MockWifiMmioBus>>::uninit());
    let ctrl = WifiController::init_in_place(&mut slot, bus);
    // JUSTIFICATION: Heap-allocated controller stays pinned at a fixed address for the test lifetime.
    // SAFETY: `slot` is heap-allocated via `Box` and is never moved before drop.
    let _ = unsafe { Pin::new_unchecked(&mut *ctrl) }
        .init_pinned(Some(STA_MAC))
        .expect("init_pinned");

    let raw_queue = Box::new(IsrRawRxQueue::<8>::new());
    ctrl.set_isr_rx_owned(true);
    WIFI_IRQ_NOTIFY.reset();

    // Set RX_NEXT_DSCR_REG to a valid running descriptor pointer (NOT halted 0x3FF0_0000).
    ctrl.lmac_mut()
        .bus_mut()
        .set_reg(RX_NEXT_DSCR_REG, 0x3FFB_B1D8);

    let mut false_requests = 0u32;
    let mut now = 1_000u64;
    for _ in 0..1_000u32 {
        WIFI_IRQ_NOTIFY.reset();
        WIFI_IRQ_NOTIFY.latch_rx_reload_deferred();
        ctrl.poll_with_isr_rx(now, &raw_queue, None)
            .expect("poll_with_isr_rx on running DMA");
        if WIFI_IRQ_NOTIFY.is_rx_service_requested() {
            false_requests += 1;
        }
        now += 1;
    }
    println!("METRIC false_rx_service_requests={false_requests}");

    // Verify genuine RX DMA halt detection (>= 25 ms at 0x3FF0_0000) still requests RX service.
    WIFI_IRQ_NOTIFY.reset();
    ctrl.lmac_mut()
        .bus_mut()
        .set_reg(RX_NEXT_DSCR_REG, 0x3FF0_0000);
    ctrl.poll_with_isr_rx(now, &raw_queue, None)
        .expect("poll_with_isr_rx halt start");
    assert!(
        !WIFI_IRQ_NOTIFY.is_rx_service_requested(),
        "initial halt observation should wait for rescue delay"
    );
    now += 25;
    ctrl.poll_with_isr_rx(now, &raw_queue, None)
        .expect("poll_with_isr_rx halt rescue");
    let real_halt_detected = u32::from(WIFI_IRQ_NOTIFY.is_rx_service_requested());
    assert_eq!(
        real_halt_detected, 1,
        "halted RX DMA for >= 25 ms must trigger RX service request"
    );
    println!("METRIC real_halt_detected={real_halt_detected}");

    WIFI_IRQ_NOTIFY.reset();
}

#[derive(Debug, Clone, Copy)]
struct TxAdaptSimMetrics {
    goodput_kbps: u64,
    down_probes: u32,
    final_mcs: u8,
    rts_pct: u32,
}

fn simulate_tx_adapt_regime(
    seed: u64,
    bursts: u32,
    mut outcome_fn: impl FnMut(u32, u8, bool, &mut DeterministicRng) -> BurstOutcome,
) -> TxAdaptSimMetrics {
    const BE: EdcaParams = EdcaParams::for_slot(HwTxSlot::AcBe);
    const LONG_BYTES: usize = 11_264;
    const SUBFRAMES: u8 = 8;
    const HT_MASK: u8 = 0xFF;
    const ACCESS_US: u64 = 160;
    const RTS_CTS_US: u64 = 128;

    let mut adapt = TxAdapt::new();
    adapt.begin_window(Some(AP_BSSID));
    let mut rng = DeterministicRng::new(seed);

    let mut delivered_bytes = 0u64;
    let mut spent_us = 0u64;
    let mut down_probes = 0u32;
    let mut rts_used = 0u32;

    for i in 0..bursts {
        let prev_mcs = adapt.burst_mcs();
        let rate = adapt.select_rate(WifiPhyRate::Mcs7Lgi, HT_MASK);
        let mcs = rate.hw_code() & 0x07;
        if let Some(cur) = prev_mcs {
            if mcs < cur {
                down_probes += 1;
            }
        }
        let airtime_us = estimate_tx_duration_us(LONG_BYTES, rate);
        let access = adapt.begin_burst(BE, rate, LONG_BYTES, airtime_us, SUBFRAMES);
        if access.rts {
            rts_used += 1;
        }
        let outcome = outcome_fn(i, mcs, access.rts, &mut rng);
        adapt.finish_burst(outcome);

        let overhead_us = ACCESS_US + if access.rts { RTS_CTS_US } else { 0 };
        match outcome {
            BurstOutcome::Acked(acked) => {
                let capped = (acked as u64).min(u64::from(SUBFRAMES));
                delivered_bytes += (LONG_BYTES as u64) * capped / u64::from(SUBFRAMES);
                spent_us += overhead_us + u64::from(airtime_us);
            }
            BurstOutcome::CtsTimeout => {
                spent_us += overhead_us;
            }
            BurstOutcome::NoBlockAck => {
                spent_us += overhead_us + u64::from(airtime_us);
            }
            BurstOutcome::Stalled(ms) => {
                spent_us += u64::from(ms).saturating_mul(1_000).max(overhead_us);
            }
        }
    }

    let goodput_kbps = (delivered_bytes * 8 * 1_000)
        .checked_div(spent_us)
        .unwrap_or(0);
    let final_mcs = adapt.burst_mcs().unwrap_or(7);
    let rts_pct = (rts_used * 100) / bursts.max(1);

    TxAdaptSimMetrics {
        goodput_kbps,
        down_probes,
        final_mcs,
        rts_pct,
    }
}

fn print_tx_adapt_metrics(regime: &str, m: TxAdaptSimMetrics) {
    println!("METRIC tx_adapt_{regime}_goodput_kbps={}", m.goodput_kbps);
    println!("METRIC tx_adapt_{regime}_down_probes={}", m.down_probes);
    println!("METRIC tx_adapt_{regime}_final_mcs={}", m.final_mcs);
    println!("METRIC tx_adapt_{regime}_rts_pct={}", m.rts_pct);
}

#[test]
fn bench_tx_adapt_four_rf_regimes() {
    // Sanity-check standalone policy constructors.
    let rate_policy = BurstRatePolicy::new();
    assert_eq!(rate_policy.mcs(), None);
    let rts_policy = RtsPolicy::new();
    assert!(rts_policy.prefers_rts());

    const BURSTS: u32 = 2_000;

    let weak_snr_loss = |mcs: u8| -> u32 {
        match mcs {
            0..=4 => 5,
            5 => 30,
            6 => 65,
            _ => 90,
        }
    };

    // 1. clean_mcs7: 5% loss across all MCS.
    let clean = simulate_tx_adapt_regime(0x1111_2222_3333_4444, BURSTS, |_i, _mcs, _rts, rng| {
        if rng.roll_pct(5) {
            BurstOutcome::NoBlockAck
        } else {
            BurstOutcome::Acked(8)
        }
    });
    assert!(clean.goodput_kbps > 0);
    print_tx_adapt_metrics("clean_mcs7", clean);

    // 2. high_noise_collision: 45% direct loss, 15% RTS loss, rate-independent.
    let collision =
        simulate_tx_adapt_regime(0x2222_3333_4444_5555, BURSTS, |_i, _mcs, rts, rng| {
            if rts {
                if rng.roll_pct(15) {
                    BurstOutcome::CtsTimeout
                } else {
                    BurstOutcome::Acked(8)
                }
            } else if rng.roll_pct(45) {
                BurstOutcome::NoBlockAck
            } else {
                BurstOutcome::Acked(8)
            }
        });
    assert!(collision.goodput_kbps > 0);
    print_tx_adapt_metrics("high_noise_collision", collision);

    // 3. weak_snr: MCS0..=4 5% loss, MCS5 30%, MCS6 65%, MCS7 90%.
    let weak = simulate_tx_adapt_regime(0x3333_4444_5555_6666, BURSTS, |_i, mcs, _rts, rng| {
        if rng.roll_pct(weak_snr_loss(mcs)) {
            BurstOutcome::NoBlockAck
        } else {
            BurstOutcome::Acked(8)
        }
    });
    assert!(weak.goodput_kbps > 0);
    print_tx_adapt_metrics("weak_snr", weak);

    // 4. dynamic_shift: 800 clean -> 600 weak -> 600 clean.
    let dynamic = simulate_tx_adapt_regime(0x4444_5555_6666_7777, BURSTS, |i, mcs, _rts, rng| {
        let loss_pct = if (800..1400).contains(&i) {
            weak_snr_loss(mcs)
        } else {
            5
        };
        if rng.roll_pct(loss_pct) {
            BurstOutcome::NoBlockAck
        } else {
            BurstOutcome::Acked(8)
        }
    });
    assert!(dynamic.goodput_kbps > 0);
    print_tx_adapt_metrics("dynamic_shift", dynamic);
}

struct ReconnectMockSink {
    channel: u8,
    rng_counter: u32,
    tx_subtypes: Vec<(u8, u8)>,
}

impl ReconnectMockSink {
    const fn new() -> Self {
        Self {
            channel: 1,
            rng_counter: 0x1234_5678,
            tx_subtypes: Vec::new(),
        }
    }

    fn take_tx_subtypes(&mut self) -> Vec<(u8, u8)> {
        core::mem::take(&mut self.tx_subtypes)
    }
}

impl StaTxSink for ReconnectMockSink {
    fn send_mpdu(
        &mut self,
        mpdu: &[u8],
        _rate: WifiPhyRate,
        _wait_ack: bool,
        _now_ms: u64,
    ) -> Result<(), StaError> {
        if let Some(&fc0) = mpdu.first() {
            self.tx_subtypes.push((self.channel, fc0));
        }
        Ok(())
    }

    fn on_channel_switch(&mut self, channel: u8) -> Result<(), StaError> {
        self.channel = channel;
        Ok(())
    }

    fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
        Ok(())
    }

    fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
        Ok(())
    }

    fn hw_random_u32(&mut self) -> Result<u32, StaError> {
        self.rng_counter = self.rng_counter.wrapping_add(1);
        Ok(self.rng_counter)
    }
}

fn deliver_ap_responses(
    sta: &mut StaMacCore,
    sink: &mut ReconnectMockSink,
    ap_seq: &mut u16,
    now_ms: u64,
    drop_pct: u32,
    rng: &mut DeterministicRng,
) {
    let mut pending = sink.take_tx_subtypes();
    while !pending.is_empty() {
        for (ch, fc0) in pending {
            if ch != AP_CHANNEL {
                continue;
            }
            match fc0 {
                // ProbeReq -> AP sends ProbeResp (subject to management RX drop).
                0x40 if !rng.roll_pct(drop_pct) => {
                    *ap_seq = ap_seq.wrapping_add(1);
                    let (frame, len) = build_open_beacon_or_probe_resp(
                        true, STA_MAC, AP_BSSID, SSID, AP_CHANNEL, *ap_seq,
                    );
                    sta.handle_rx_mpdu(&frame[..len], -55, now_ms, sink, |_| {})
                        .expect("handle ProbeResp");
                }
                // AuthReq -> AP sends AuthResp (subject to management RX drop).
                0xB0 if !rng.roll_pct(drop_pct) => {
                    *ap_seq = ap_seq.wrapping_add(1);
                    let frame = build_auth_resp(AP_BSSID, STA_MAC, *ap_seq);
                    sta.handle_rx_mpdu(&frame, -55, now_ms, sink, |_| {})
                        .expect("handle AuthResp");
                }
                // AssocReq -> AP sends AssocResp (subject to management RX drop).
                0x00 if !rng.roll_pct(drop_pct) => {
                    *ap_seq = ap_seq.wrapping_add(1);
                    let frame = build_assoc_resp(AP_BSSID, STA_MAC, 1, *ap_seq);
                    sta.handle_rx_mpdu(&frame, -55, now_ms, sink, |_| {})
                        .expect("handle AssocResp");
                }
                _ => {}
            }
        }
        pending = sink.take_tx_subtypes();
    }
}

fn drive_until_connected(
    sta: &mut StaMacCore,
    sink: &mut ReconnectMockSink,
    ap_seq: &mut u16,
    now_ms: &mut u64,
    drop_pct: u32,
    rng: &mut DeterministicRng,
    max_wait_ms: u64,
) -> Option<u64> {
    let start_ms = *now_ms;
    deliver_ap_responses(sta, sink, ap_seq, *now_ms, drop_pct, rng);
    while sta.state() != StaState::Connected {
        if now_ms.saturating_sub(start_ms) >= max_wait_ms {
            return None;
        }
        *now_ms += 5;
        match sta.poll_tick(*now_ms, sink) {
            Ok(()) | Err(StaError::NoSuitableAp) => {}
            Err(err) => panic!("unexpected sta poll_tick error: {err:?}"),
        }
        deliver_ap_responses(sta, sink, ap_seq, *now_ms, drop_pct, rng);
    }
    Some(now_ms.saturating_sub(start_ms))
}

#[test]
fn bench_high_noise_25_cycle_reconnect() {
    let cfg = StaConnectConfig::from_slices(SSID, b"", None, -90).expect("valid open config");
    let mut sta = Box::new(StaMacCore::new(STA_MAC));
    let mut sink = ReconnectMockSink::new();
    let mut ap_seq = 1u16;
    let mut now_ms = 1_000u64;
    let mut rng = DeterministicRng::new(0x5555_6666_7777_8888);

    // Initial clean association so cycles measure unexpected-disconnect reconnects.
    sta.start_connect(cfg, now_ms, &mut sink)
        .expect("initial start_connect");
    let init_ms = drive_until_connected(
        &mut sta,
        &mut sink,
        &mut ap_seq,
        &mut now_ms,
        0,
        &mut rng,
        15_000,
    );
    assert!(init_ms.is_some(), "initial clean connect should succeed");
    assert_eq!(sta.state(), StaState::Connected);

    // 0% drop clean control reconnect.
    ap_seq = ap_seq.wrapping_add(1);
    let clean_deauth = build_deauth(AP_BSSID, STA_MAC, 7, ap_seq);
    sta.handle_rx_mpdu(&clean_deauth, -55, now_ms, &mut sink, |_| {})
        .expect("inject clean deauth");
    assert_eq!(sta.state(), StaState::Disconnected);
    let clean_ms = drive_until_connected(
        &mut sta,
        &mut sink,
        &mut ap_seq,
        &mut now_ms,
        0,
        &mut rng,
        15_000,
    )
    .expect("clean control reconnect should succeed");

    // 25 reconnect cycles under deterministic 40% management RX drop.
    const CYCLES: usize = 25;
    let mut latencies_ms = Vec::with_capacity(CYCLES);
    let mut ok_count = 0usize;
    for _ in 0..CYCLES {
        now_ms += 20;
        ap_seq = ap_seq.wrapping_add(1);
        let deauth = build_deauth(AP_BSSID, STA_MAC, 7, ap_seq);
        sta.handle_rx_mpdu(&deauth, -55, now_ms, &mut sink, |_| {})
            .expect("inject unexpected deauth");
        assert_eq!(sta.state(), StaState::Disconnected);

        if let Some(dt_ms) = drive_until_connected(
            &mut sta,
            &mut sink,
            &mut ap_seq,
            &mut now_ms,
            40,
            &mut rng,
            60_000,
        ) {
            ok_count += 1;
            latencies_ms.push(dt_ms);
        }
    }

    assert_eq!(
        ok_count, CYCLES,
        "all 25 high-noise reconnect cycles should recover"
    );
    latencies_ms.sort_unstable();
    let p50_ms = latencies_ms[latencies_ms.len() / 2];
    let p95_idx = (latencies_ms.len() * 95).saturating_sub(1) / 100;
    let p95_ms = latencies_ms[p95_idx];
    let max_ms = *latencies_ms.last().expect("non-empty latencies");

    println!("METRIC reconnect_noise_ok={ok_count}");
    println!("METRIC reconnect_noise_p50_ms={p50_ms}");
    println!("METRIC reconnect_noise_p95_ms={p95_ms}");
    println!("METRIC reconnect_noise_max_ms={max_ms}");
    println!("METRIC reconnect_clean_ms={clean_ms}");
}

#[test]
fn bench_wmm_tx_queue_and_poll_throughput() {
    let _guard = HOST_MOCK_TEST_LOCK
        .lock()
        .expect("host mock lock not poisoned");
    host_mock_reset();
    host_mock_set_phy_enabled(true);

    let mut bus = MockWifiMmioBus::new();
    bus.auto_init_3d24 = true;
    bus.auto_tx_done = true;
    bus.auto_tx_status = 0;

    let mut slot = Box::new(MaybeUninit::<WifiController<Esp32Chip, MockWifiMmioBus>>::uninit());
    let ctrl = WifiController::init_in_place(&mut slot, bus);
    // JUSTIFICATION: Heap-allocated controller stays pinned at a fixed address for the test lifetime.
    // SAFETY: `slot` is heap-allocated via `Box` and is never moved before drop.
    let _ = unsafe { Pin::new_unchecked(&mut *ctrl) }
        .init_pinned(Some(STA_MAC))
        .expect("init_pinned");

    let cfg = StaConnectConfig::from_slices(SSID, b"", None, -90).expect("valid open config");
    let mut now = 1_000u64;
    ctrl.connect(cfg, now).expect("connect open AP");
    assert_eq!(ctrl.state(), StaState::Scanning);

    let mut ap_seq = 1u16;
    let (beacon, beacon_len) =
        build_open_beacon_or_probe_resp(false, [0xFF; 6], AP_BSSID, SSID, AP_CHANNEL, ap_seq);
    for _ in 0..20 {
        if host_mock_snapshot().channel == AP_CHANNEL {
            ctrl.push_mock_rx_mpdu(&beacon[..beacon_len], -55)
                .expect("push beacon");
        }
        now += 115;
        ctrl.poll(now).expect("scan poll");
        if ctrl.state() == StaState::AuthWait {
            break;
        }
    }
    assert_eq!(ctrl.state(), StaState::AuthWait);

    ap_seq += 1;
    let auth_resp = build_auth_resp(AP_BSSID, STA_MAC, ap_seq);
    now += 10;
    ctrl.push_mock_rx_mpdu(&auth_resp, -55)
        .expect("push auth resp");
    ctrl.poll(now).expect("poll auth resp");
    assert_eq!(ctrl.state(), StaState::AssocWait);

    ap_seq += 1;
    let assoc_resp = build_assoc_resp(AP_BSSID, STA_MAC, 1, ap_seq);
    now += 10;
    ctrl.push_mock_rx_mpdu(&assoc_resp, -55)
        .expect("push assoc resp");
    ctrl.poll(now).expect("poll assoc resp");
    assert_eq!(ctrl.state(), StaState::Connected);

    // Prepare a deterministic 128-byte IPv4/UDP-like Ethernet payload.
    let mut eth_frame = [0u8; 128];
    eth_frame[0..6].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE]);
    eth_frame[6..12].copy_from_slice(&STA_MAC);
    eth_frame[12..14].copy_from_slice(&[0x08, 0x00]);
    for (idx, b) in eth_frame[14..].iter_mut().enumerate() {
        *b = (idx as u8).wrapping_mul(31).wrapping_add(7);
    }

    const TOTAL_FRAMES: u32 = 2_000;
    let baseline_tx = ctrl.sta_tx_frames_total();

    let start = StdInstant::now();
    let mut enqueued = 0u32;
    let mut batches = 0u32;
    while enqueued < TOTAL_FRAMES {
        {
            let (mut sta_dev, _ap_dev) = ctrl.split_devices();
            let smol_now = SmolInstant::from_millis(now as i64);
            while enqueued < TOTAL_FRAMES {
                let Some(tok) = sta_dev.transmit(smol_now) else {
                    break;
                };
                tok.consume(eth_frame.len(), |buf| {
                    buf.copy_from_slice(&eth_frame);
                });
                enqueued += 1;
            }
        }
        now += 1;
        ctrl.poll(now).expect("poll drain batch");
        batches += 1;
        assert!(batches <= TOTAL_FRAMES + 64, "WMM TX queue stalled");
    }

    // Drain any remaining queued/in-flight frames.
    let mut drain_polls = 0u32;
    while ctrl.sta_tx_frames_total().saturating_sub(baseline_tx) < TOTAL_FRAMES {
        now += 1;
        ctrl.poll(now).expect("poll final drain");
        drain_polls += 1;
        assert!(drain_polls < 1_000, "WMM TX final drain did not complete");
    }
    let elapsed = start.elapsed();

    assert_eq!(enqueued, TOTAL_FRAMES);
    assert!(ctrl.sta_tx_frames_total().saturating_sub(baseline_tx) >= TOTAL_FRAMES);

    let ns_per_frame = (elapsed.as_secs_f64() * 1e9) / f64::from(TOTAL_FRAMES);
    println!("METRIC wmm_poll_ns_per_frame={ns_per_frame:.2}");
}

#[test]
fn bench_isr_raw_rx_queue_and_poll() {
    let raw_queue = Box::new(IsrRawRxQueue::<16>::new());
    assert_eq!(raw_queue.capacity(), 15);

    const BURST_FRAMES: usize = 8;
    const FRAME_LEN: usize = 1_460;
    const BURSTS: usize = 2_000;

    let mut mpdus = vec![[0u8; FRAME_LEN]; BURST_FRAMES];
    let mut ctrls = [WifiRxCtrl::zeroed(); BURST_FRAMES];
    for i in 0..BURST_FRAMES {
        for (j, byte) in mpdus[i].iter_mut().enumerate() {
            *byte = ((j as u8).wrapping_mul(17)) ^ ((i as u8).wrapping_mul(53).wrapping_add(11));
        }
        mpdus[i][0] = 0x88;
        mpdus[i][1] = 0x02;
        ctrls[i] = WifiRxCtrl {
            rssi: -45 - (i as i8),
            rate: 0x10 + (i as u8),
            sig_mode: 2,
            mcs: (i as u8) & 0x07,
            cwb: false,
            aggregation: true,
            sgi: false,
            noise_floor: -95,
            ampdu_cnt: BURST_FRAMES as u8,
            channel: AP_CHANNEL,
            secondary_channel: 0,
            timestamp_us: 100_000 + (i as u32) * 128,
            ant: 0,
            sig_len: (FRAME_LEN + 4) as u16,
            rx_state: 0,
        };
    }

    let mut pop_buf = [0u8; 1600];

    // Full byte-for-byte integrity and wrap-around verification across 4 bursts (32 frames).
    for _ in 0..4 {
        for i in 0..BURST_FRAMES {
            assert!(
                raw_queue.push(ctrls[i], &mpdus[i]),
                "IsrRawRxQueue<16> push failed during verification"
            );
        }
        assert_eq!(raw_queue.len(), BURST_FRAMES);
        for i in 0..BURST_FRAMES {
            let (got_ctrl, got_len) = raw_queue
                .pop(&mut pop_buf)
                .expect("IsrRawRxQueue<16> pop failed during verification");
            assert_eq!(got_ctrl, ctrls[i], "WifiRxCtrl mismatch at burst frame {i}");
            assert_eq!(
                got_len, FRAME_LEN,
                "MPDU length mismatch at burst frame {i}"
            );
            assert_eq!(
                &pop_buf[..got_len],
                &mpdus[i][..],
                "MPDU byte mismatch at burst frame {i}"
            );
        }
        assert!(raw_queue.is_empty());
    }

    // Timed 2,000 bursts of 8 x 1,460 B push + pop.
    let start = StdInstant::now();
    for burst in 0..BURSTS {
        for i in 0..BURST_FRAMES {
            let ok = raw_queue.push(black_box(ctrls[i]), black_box(&mpdus[i]));
            assert!(ok, "queue push failed at burst {burst} frame {i}");
        }
        for i in 0..BURST_FRAMES {
            let (got_ctrl, got_len) = raw_queue
                .pop(&mut pop_buf)
                .expect("queue pop failed during timed burst");
            assert_eq!(got_ctrl, ctrls[i]);
            assert_eq!(got_len, FRAME_LEN);
            if burst == 0 || burst + 1 == BURSTS {
                assert_eq!(&pop_buf[..got_len], &mpdus[i][..]);
            } else {
                black_box((pop_buf[0], pop_buf[FRAME_LEN / 2], pop_buf[FRAME_LEN - 1]));
            }
        }
    }
    let elapsed = start.elapsed();
    assert!(raw_queue.is_empty());

    let total_frames = (BURSTS * BURST_FRAMES) as f64;
    let ns_per_frame = (elapsed.as_secs_f64() * 1e9) / total_frames;
    println!("METRIC isr_rx_push_pop_1460b_ns_per_frame={ns_per_frame:.2}");

    // Exercise `WifiController::poll_with_isr_rx` consuming from `IsrRawRxQueue<16>`.
    let _guard = HOST_MOCK_TEST_LOCK
        .lock()
        .expect("host mock lock not poisoned");
    host_mock_reset();
    host_mock_set_phy_enabled(true);
    WIFI_IRQ_NOTIFY.reset();

    let mut bus = MockWifiMmioBus::new();
    bus.auto_init_3d24 = true;
    bus.auto_tx_done = true;

    let mut slot = Box::new(MaybeUninit::<WifiController<Esp32Chip, MockWifiMmioBus>>::uninit());
    let ctrl = WifiController::init_in_place(&mut slot, bus);
    // JUSTIFICATION: Heap-allocated controller stays pinned at a fixed address for the test lifetime.
    // SAFETY: `slot` is heap-allocated via `Box` and is never moved before drop.
    let _ = unsafe { Pin::new_unchecked(&mut *ctrl) }
        .init_pinned(Some(STA_MAC))
        .expect("init_pinned");
    ctrl.set_isr_rx_owned(true);
    ctrl.lmac_mut()
        .bus_mut()
        .set_reg(RX_NEXT_DSCR_REG, 0x3FFB_B1D8);

    let (beacon, beacon_len) =
        build_open_beacon_or_probe_resp(false, [0xFF; 6], AP_BSSID, SSID, AP_CHANNEL, 1);
    let mut beacon_with_fcs = [0u8; 132];
    beacon_with_fcs[..beacon_len].copy_from_slice(&beacon[..beacon_len]);
    let mut beacon_ctrl = WifiRxCtrl::zeroed();
    beacon_ctrl.rssi = -55;
    beacon_ctrl.channel = AP_CHANNEL;
    beacon_ctrl.sig_len = (beacon_len + 4) as u16;
    assert!(raw_queue.push(beacon_ctrl, &beacon_with_fcs[..beacon_len + 4]));
    ctrl.poll_with_isr_rx(1_000, &raw_queue, None)
        .expect("poll_with_isr_rx drain");
    assert!(
        raw_queue.is_empty(),
        "poll_with_isr_rx must drain raw_queue"
    );
    WIFI_IRQ_NOTIFY.reset();
}

fn run_tx_ba_bench<const WIN: usize>() -> f64 {
    const CYCLES: usize = 4_000;
    const BURST: usize = 8;
    const FRAME_LEN: usize = 1_460;

    let mut slot = Box::new(MaybeUninit::<TxBaSession<WIN>>::uninit());
    // JUSTIFICATION: `TxBaSession<64>` exceeds 100 KiB; initializing in place inside
    // a heap-allocated `MaybeUninit` avoids large stack temporaries.
    // SAFETY: `slot.as_mut_ptr()` is valid, non-null, aligned, and initialized completely
    // by `TxBaSession::init_in_place` before `assume_init_mut()`.
    let session = unsafe {
        TxBaSession::<WIN>::init_in_place(slot.as_mut_ptr());
        slot.assume_init_mut()
    };
    session.activate(0, 0, WIN as u8);

    let mut mpdu = [0u8; FRAME_LEN];
    mpdu[0] = 0x88; // QoS Data
    mpdu[1] = 0x01; // ToDS
    mpdu[4..10].copy_from_slice(&AP_BSSID);
    mpdu[10..16].copy_from_slice(&STA_MAC);
    mpdu[16..22].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE]);
    for (idx, byte) in mpdu[26..].iter_mut().enumerate() {
        *byte = (idx as u8).wrapping_mul(29).wrapping_add(3);
    }

    let mut retry_buf = [0u8; 1600];
    let mut base_seq = 0u16;

    // Retire 5 frames (offsets 0, 2, 3, 5, 7) and leave 3 holes (offsets 1, 4, 6).
    const PARTIAL_BA_BITMAP: u64 = 0b1010_1101;

    let start = StdInstant::now();
    for _ in 0..CYCLES {
        for i in 0..BURST {
            let seq = (base_seq.wrapping_add(i as u16)) & 0x0FFF;
            mpdu[22..24].copy_from_slice(&(seq << 4).to_le_bytes());
            session
                .queue_frame(seq, black_box(&mpdu))
                .expect("queue_frame");
        }

        session.set_pending_duration(black_box(128));

        let mut pending_sum = 0usize;
        for _ in 0..16 {
            pending_sum += black_box(session.pending_count());
        }
        assert_eq!(pending_sum, 16 * BURST);

        let partial_acked = session.process_block_ack(base_seq, black_box(PARTIAL_BA_BITMAP));
        assert_eq!(partial_acked, 5);
        assert_eq!(session.pending_count(), 3);

        session.mark_pending_retry();
        for retry_idx in 0..3 {
            let (rseq, rlen) = session
                .next_retry_frame(retry_idx, &mut retry_buf)
                .expect("next_retry_frame");
            assert_eq!(rlen, FRAME_LEN);
            assert_ne!(retry_buf[1] & 0x08, 0, "FC Retry bit must be set");
            black_box((rseq, rlen, retry_buf[2]));
        }

        let final_acked = session.process_block_ack(session.win_start(), black_box(0xFF));
        assert_eq!(final_acked, 3);
        assert_eq!(session.pending_count(), 0);

        base_seq = (base_seq.wrapping_add(BURST as u16)) & 0x0FFF;
        assert_eq!(session.win_start(), base_seq);
    }
    let elapsed = start.elapsed();

    (elapsed.as_secs_f64() * 1e9) / (CYCLES as f64)
}

#[test]
fn bench_tx_ba_session_win8_and_win64() {
    let win8_ns = run_tx_ba_bench::<8>();
    let win64_ns = run_tx_ba_bench::<64>();
    println!("METRIC tx_ba_win8_ns_per_cycle={win8_ns:.2}");
    println!("METRIC tx_ba_win64_ns_per_cycle={win64_ns:.2}");
}

#[test]
fn bench_wmm_queued_1460b_drain() {
    let _guard = HOST_MOCK_TEST_LOCK
        .lock()
        .expect("host mock lock not poisoned");
    host_mock_reset();
    host_mock_set_phy_enabled(true);

    let mut bus = MockWifiMmioBus::new();
    bus.auto_init_3d24 = true;
    bus.auto_tx_done = true;
    bus.auto_tx_status = 0;

    let mut slot = Box::new(MaybeUninit::<WifiController<Esp32Chip, MockWifiMmioBus>>::uninit());
    let ctrl = WifiController::init_in_place(&mut slot, bus);
    // JUSTIFICATION: Heap-allocated controller stays pinned at a fixed address for the test lifetime.
    // SAFETY: `slot` is heap-allocated via `Box` and is never moved before drop.
    let _ = unsafe { Pin::new_unchecked(&mut *ctrl) }
        .init_pinned(Some(STA_MAC))
        .expect("init_pinned");

    let cfg = StaConnectConfig::from_slices(SSID, b"", None, -90).expect("valid open config");
    let mut now = 1_000u64;
    ctrl.connect(cfg, now).expect("connect open AP");
    assert_eq!(ctrl.state(), StaState::Scanning);

    let mut ap_seq = 1u16;
    let (beacon, beacon_len) =
        build_open_beacon_or_probe_resp(false, [0xFF; 6], AP_BSSID, SSID, AP_CHANNEL, ap_seq);
    for _ in 0..20 {
        if host_mock_snapshot().channel == AP_CHANNEL {
            ctrl.push_mock_rx_mpdu(&beacon[..beacon_len], -55)
                .expect("push beacon");
        }
        now += 115;
        ctrl.poll(now).expect("scan poll");
        if ctrl.state() == StaState::AuthWait {
            break;
        }
    }
    assert_eq!(ctrl.state(), StaState::AuthWait);

    ap_seq += 1;
    let auth_resp = build_auth_resp(AP_BSSID, STA_MAC, ap_seq);
    now += 10;
    ctrl.push_mock_rx_mpdu(&auth_resp, -55)
        .expect("push auth resp");
    ctrl.poll(now).expect("poll auth resp");
    assert_eq!(ctrl.state(), StaState::AssocWait);

    ap_seq += 1;
    let assoc_resp = build_assoc_resp(AP_BSSID, STA_MAC, 1, ap_seq);
    now += 10;
    ctrl.push_mock_rx_mpdu(&assoc_resp, -55)
        .expect("push assoc resp");
    ctrl.poll(now).expect("poll assoc resp");
    assert_eq!(ctrl.state(), StaState::Connected);

    // Deterministic 1,460-byte IPv4 Ethernet payload.
    let mut eth_frame = [0u8; 1_460];
    eth_frame[0..6].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE]);
    eth_frame[6..12].copy_from_slice(&STA_MAC);
    eth_frame[12..14].copy_from_slice(&[0x08, 0x00]);
    eth_frame[14] = 0x45;
    eth_frame[15] = 0x00;
    for (idx, b) in eth_frame[16..].iter_mut().enumerate() {
        *b = (idx as u8).wrapping_mul(31).wrapping_add(7);
    }

    const ROUNDS: u32 = 100;
    const FRAMES_PER_ROUND: u32 = 24;
    const TOTAL_FRAMES: u32 = ROUNDS * FRAMES_PER_ROUND;

    let baseline_tx = ctrl.sta_tx_frames_total();
    let baseline_failures = ctrl.pending_eth_tx_failures();

    let start = StdInstant::now();
    let mut total_enqueued = 0u32;
    let mut observed_queued = 0usize;
    for _ in 0..ROUNDS {
        let mut round_enqueued = 0u32;
        while round_enqueued < FRAMES_PER_ROUND {
            // Hold TX busy so frames stage in `WmmTxQueue` instead of bypassing it.
            ctrl.lmac_mut().bus_mut().auto_tx_done = false;
            {
                let (mut sta_dev, _ap_dev) = ctrl.split_devices();
                let smol_now = SmolInstant::from_millis(now as i64);
                while round_enqueued < FRAMES_PER_ROUND {
                    let Some(tok) = sta_dev.transmit(smol_now) else {
                        break;
                    };
                    tok.consume(eth_frame.len(), |buf| {
                        buf.copy_from_slice(black_box(&eth_frame));
                    });
                    round_enqueued += 1;
                    total_enqueued += 1;
                }
            }
            observed_queued += ctrl.wmm_tx_queue_len();

            // Release TX completion and drain all staged WMM frames.
            ctrl.lmac_mut().bus_mut().auto_tx_done = true;
            now += 1;
            ctrl.poll(now).expect("poll drain wmm batch");
        }
    }

    let mut drain_polls = 0u32;
    while ctrl.wmm_tx_queue_len() > 0 || ctrl.is_tx_in_flight() {
        now += 1;
        ctrl.poll(now).expect("poll final wmm drain");
        drain_polls += 1;
        assert!(drain_polls < 1_000, "WMM queued 1460B drain stalled");
    }
    let elapsed = start.elapsed();

    assert_eq!(ctrl.state(), StaState::Connected);
    assert_eq!(total_enqueued, TOTAL_FRAMES);
    assert!(
        observed_queued >= (ROUNDS as usize) * 20,
        "expected WMM TX staging while busy, saw {observed_queued} queued slots"
    );
    assert_eq!(
        ctrl.pending_eth_tx_failures(),
        baseline_failures,
        "WMM queued 1460B drain must have zero drops"
    );
    assert_eq!(
        ctrl.sta_tx_frames_total().saturating_sub(baseline_tx),
        TOTAL_FRAMES,
        "WMM queued 1460B drain frame count mismatch"
    );

    let ns_per_frame = (elapsed.as_secs_f64() * 1e9) / f64::from(TOTAL_FRAMES);
    println!("METRIC wmm_queued_1460b_ns_per_frame={ns_per_frame:.2}");
}

#[test]
fn bench_rx_ba_reorder_inorder_and_ooo() {
    let mut ba = Box::new(RxBaSession::<8>::new());
    ba.start(0, 0, 8);

    let mut frame_a = [0u8; 1_460];
    let mut frame_b = [0u8; 1_460];
    for i in 0..1_460 {
        frame_a[i] = (i as u8).wrapping_mul(19).wrapping_add(5);
        frame_b[i] = (i as u8).wrapping_mul(43).wrapping_add(11);
    }
    let mut out = [0u8; 1_600];

    // 1. In-order fast path (10,000 frames).
    const INORDER_ITERS: usize = 10_000;
    let mut seq = 0u16;
    let t0 = StdInstant::now();
    for i in 0..INORDER_ITERS {
        let res = ba.insert_or_deliver(0, seq, black_box(&frame_a), i as u64);
        assert_eq!(res, BaInsertResult::DeliverNow);
        seq = (seq + 1) & 0x0FFF;
    }
    let inorder_ns = (t0.elapsed().as_secs_f64() * 1e9) / (INORDER_ITERS as f64);

    // 2. Out-of-order 1-hole insert + release (2,000 cycles x 2 frames = 4,000 frames).
    const OOO_CYCLES: usize = 2_000;
    let mut now_ms = 20_000u64;
    let t1 = StdInstant::now();
    for _ in 0..OOO_CYCLES {
        let s0 = seq;
        let s1 = (seq + 1) & 0x0FFF;
        assert_eq!(
            ba.insert_or_deliver(0, s1, black_box(&frame_b), now_ms),
            BaInsertResult::Buffered
        );
        assert_eq!(
            ba.insert_or_deliver(0, s0, black_box(&frame_a), now_ms + 1),
            BaInsertResult::DeliverNow
        );
        let popped_len = ba.pop_ready(&mut out).expect("pop reordered s1");
        assert_eq!(popped_len, frame_b.len());
        black_box((out[0], out[popped_len - 1]));
        seq = (seq + 2) & 0x0FFF;
        now_ms += 2;
    }
    let ooo_ns = (t1.elapsed().as_secs_f64() * 1e9) / (OOO_CYCLES as f64);
    assert_eq!(&out[..frame_b.len()], &frame_b[..]);

    // 3. Idle flush_aged ticks (50,000 ticks with empty reorder buffer).
    const IDLE_TICKS: usize = 50_000;
    let t2 = StdInstant::now();
    for tick in 0..IDLE_TICKS {
        ba.flush_aged(now_ms + (tick as u64), BA_STALL_TIMEOUT_MS);
    }
    let idle_flush_ns = (t2.elapsed().as_secs_f64() * 1e9) / (IDLE_TICKS as f64);

    println!("METRIC rx_ba_inorder_1460b_ns={inorder_ns:.2}");
    println!("METRIC rx_ba_ooo_1460b_ns={ooo_ns:.2}");
    println!("METRIC rx_ba_idle_flush_ns={idle_flush_ns:.2}");
}

#[test]
fn bench_tx_adapt_cpu_overhead() {
    const BE: EdcaParams = EdcaParams::for_slot(HwTxSlot::AcBe);
    const LONG_BYTES: usize = 11_264;
    const SUBFRAMES: u8 = 8;
    const HT_MASK: u8 = 0xFF;
    const BURSTS: u32 = 50_000;

    let mut adapt = TxAdapt::new();
    adapt.begin_window(Some(AP_BSSID));

    let t0 = StdInstant::now();
    let mut rts_cnt = 0u32;
    for i in 0..BURSTS {
        let rate = adapt.select_rate(WifiPhyRate::Mcs7Lgi, HT_MASK);
        let airtime_us = estimate_tx_duration_us(LONG_BYTES, rate);
        let access = adapt.begin_burst(BE, rate, LONG_BYTES, airtime_us, SUBFRAMES);
        if access.rts {
            rts_cnt += 1;
        }
        // Mix mostly full-BA ACKs (90%) with occasional partial ACKs (10%).
        let outcome = if i % 10 == 0 {
            BurstOutcome::Acked(6)
        } else {
            BurstOutcome::Acked(8)
        };
        adapt.finish_burst(black_box(outcome));
    }
    let elapsed = t0.elapsed();
    let stats = adapt.stats();
    assert_eq!(stats.rts_ok + stats.direct_ok, BURSTS);
    assert!(rts_cnt > 0);
    black_box((stats, adapt.burst_mcs()));

    let ns_per_burst = (elapsed.as_secs_f64() * 1e9) / f64::from(BURSTS);
    println!("METRIC tx_adapt_full_ba_ns_per_burst={ns_per_burst:.2}");
}

#[test]
fn bench_idle_sta_receive_and_sw_ccmp_rx() {
    let _guard = HOST_MOCK_TEST_LOCK
        .lock()
        .expect("host mock lock not poisoned");
    host_mock_reset();
    host_mock_set_phy_enabled(true);

    let mut bus = MockWifiMmioBus::new();
    bus.auto_init_3d24 = true;
    bus.auto_tx_done = true;

    let mut slot = Box::new(MaybeUninit::<WifiController<Esp32Chip, MockWifiMmioBus>>::uninit());
    let ctrl = WifiController::init_in_place(&mut slot, bus);
    // JUSTIFICATION: Heap-allocated controller stays pinned at a fixed address for the test lifetime.
    // SAFETY: `slot` is heap-allocated via `Box` and is never moved before drop.
    let _ = unsafe { Pin::new_unchecked(&mut *ctrl) }
        .init_pinned(Some(STA_MAC))
        .expect("init_pinned");

    const IDLE_POLLS: usize = 100_000;
    let mut none_count = 0usize;
    {
        let (mut sta_dev, _ap_dev) = ctrl.split_devices();
        let now = SmolInstant::from_millis(1_000);
        let t0 = StdInstant::now();
        for _ in 0..IDLE_POLLS {
            if black_box(sta_dev.receive(now)).is_none() {
                none_count += 1;
            }
        }
        let idle_ns = (t0.elapsed().as_secs_f64() * 1e9) / (IDLE_POLLS as f64);
        assert_eq!(none_count, IDLE_POLLS);
        println!("METRIC sta_idle_receive_ns_per_poll={idle_ns:.2}");
    }

    // Software CCMP RX decapsulation (1,514 B Ethernet-II + EAPOL verification).
    let tk = [0x42u8; 16];
    let mut eth_in = [0u8; 1_514];
    eth_in[0..6].copy_from_slice(&STA_MAC);
    eth_in[6..12].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE]);
    eth_in[12..14].copy_from_slice(&[0x08, 0x00]);
    for (i, b) in eth_in[14..].iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(23).wrapping_add(9);
    }

    let mut rx_hdr = [0u8; 26];
    rx_hdr[0] = 0x88; // QoS Data
    rx_hdr[1] = 0x42; // Protected=1, FromDS=1
    rx_hdr[4..10].copy_from_slice(&STA_MAC);
    rx_hdr[10..16].copy_from_slice(&AP_BSSID);
    rx_hdr[16..22].copy_from_slice(&eth_in[6..12]);
    rx_hdr[22..24].copy_from_slice(&(1u16 << 4).to_le_bytes());

    let llc = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, eth_in[12], eth_in[13]];
    let mut mpdu_buf = [0u8; 1_600];
    let mpdu_len = ccmp_encrypt_mpdu_split(&tk, 0, 1, &rx_hdr, &llc, &eth_in[14..], &mut mpdu_buf)
        .expect("encrypt rx data mpdu");

    let ctx = RxDataContext {
        ptk: Some(&tk),
        gtk: None,
        expected_bssid: &AP_BSSID,
        sta_mac: &STA_MAC,
        bss_protected: true,
        hw_ccmp_decrypted: false,
    };
    let mut scratch = [0u8; 1_600];
    let mut eth_out = [0u8; 1_600];

    // Verify Ethernet-II exact output.
    let outcome = rx_80211_data_to_eth_ext(&mpdu_buf[..mpdu_len], &mut scratch, &mut eth_out, &ctx)
        .expect("rx_80211_data_to_eth_ext data");
    match outcome {
        RxDataOutcome::Ethernet { len, ccmp } => {
            assert_eq!(len, eth_in.len());
            assert_eq!(&eth_out[..len], &eth_in[..]);
            assert_eq!(ccmp.expect("ccmp meta").pn, 1);
        }
        RxDataOutcome::Eapol { .. } => panic!("expected Ethernet outcome"),
    }

    // Verify encrypted EAPOL (0x888E) exact output including tight out_eth buffer.
    let eapol_llc = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E];
    let eapol_body = [0x02u8, 0x03, 0x00, 0x5F, 0xDE, 0xAD, 0xBE, 0xEF];
    let mut eapol_mpdu = [0u8; 128];
    let eapol_mpdu_len =
        ccmp_encrypt_mpdu_split(&tk, 0, 2, &rx_hdr, &eapol_llc, &eapol_body, &mut eapol_mpdu)
            .expect("encrypt eapol mpdu");
    let mut tight_out = [0u8; 8];
    let eapol_out = rx_80211_data_to_eth_ext(
        &eapol_mpdu[..eapol_mpdu_len],
        &mut scratch,
        &mut tight_out,
        &ctx,
    )
    .expect("rx_80211_data_to_eth_ext tight eapol");
    match eapol_out {
        RxDataOutcome::Eapol { len, .. } => {
            assert_eq!(len, eapol_body.len());
            assert_eq!(&tight_out[..len], &eapol_body[..]);
        }
        RxDataOutcome::Ethernet { .. } => panic!("expected Eapol outcome"),
    }

    const RX_ITERS: usize = 500;
    let t1 = StdInstant::now();
    for _ in 0..RX_ITERS {
        let out = rx_80211_data_to_eth_ext(
            black_box(&mpdu_buf[..mpdu_len]),
            &mut scratch,
            &mut eth_out,
            black_box(&ctx),
        )
        .expect("timed rx_80211_data_to_eth_ext");
        black_box((out, eth_out[0], eth_out[1513]));
    }
    let rx_ns = (t1.elapsed().as_secs_f64() * 1e9) / (RX_ITERS as f64);
    println!("METRIC rx_80211_sw_ccmp_1514b_ns={rx_ns:.2}");
}
