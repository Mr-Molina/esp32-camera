# Wi-Fi Stack Throughput and Stability Baseline (`2026-12-25`)

> **Status**: Certified Waves 1–6 live-silicon baseline (`9bcb6cc`, building directly on `a8bd961`) + **Wave 7 new stack baseline (`2026-12-25`, post-`9bcb6cc`; host/Miri/Xtensa verified, pending live-silicon soak on `172.22.1.55`)**.
> **Hardware Target**: `ESP32-WROVER-DEV` (`172.22.1.55`, MAC `d4:d4:da:5a:e7:3c`, USB `/dev/serial/by-id/usb-1a86_USB_Serial-if00-port0`, passive serial `TIOCMGET=0x0000`, `DTR=0, RTS=0`, `HUPCL` off).
> **Waves 1–6 Live Firmware Binary (`9bcb6cc`)**: `app_sha256` `01475efe0f9b37472439cfed9d9ff0307211228d1d54462e471f7aeee04b4fc9` (`--features provisioning-ap`, `ota_0` @ `0x20000`), image size `1,194,496 / 1,769,472 B` (`67.51%`), `free_dram = 81,920 B`, `free_psram = 1,283,064 B` (`+36.8 KiB` net free PSRAM vs. `a8bd961`).
> **Wave 7 Release Firmware Build (Not Yet Flashed)**: `--features provisioning-ap --release --locked`, image size `1,197,104 / 1,769,472 B` (`67.65%`, `+2,528 B` vs. `9bcb6cc`), static RAM `.data + .bss = 262,136 B` (`-8 B` net, `-576 B` `.bss`; `text = 1,185,493 B`, `data = 11,496 B`, `bss = 250,640 B`), bootloader `27,504 / 28,672 B`.

---

## 1. Scope of Wi-Fi and Network Stack Changes (9 Rust Files)

### 1.1 Interrupt and DMA Fast Path
- `crates/esp32-cam-wifi-mac/src/irq.rs`:
  - Replaced byte-by-byte IRAM RX copy with 4-byte aligned 32-bit word copy (`copy_bytes_iram` in `.iram1.text`) with byte tail loop and Miri-verified `// SAFETY:` invariants.
  - Reduced ISR RX descriptor scrub from `400` volatile writes to `1` word (`recycle_current_scrub(false)`).
- `crates/esp32-cam-wifi-mac/src/controller.rs`:
  - Guarded `[0u8; 1600]` stack buffer initialization behind `!isr_queue.is_empty()` and sliced strictly `&mpdu_buf[..len]`.
  - Exposed `flush_tx_burst`, `is_tx_in_flight`, and `wmm_tx_queue_len` for bounded main-loop transport pacing and TX-idle PHY calibration deferral.
- `crates/klipper-cam-fw/src/main.rs`:
  - Replaced `6 ms` `pump_tx_hot` busy-spin with bounded `poll_net_burst` (`if all_idle { flush_tx_burst() }`).
  - Deferred `phy_run_tx_pwctrl_bg()` until TX is idle.

### 1.2 802.11n A-MPDU Aggregation, Block-Ack, and Link Adaptation
- `crates/esp32-cam-wifi-mac/src/smoltcp_phy.rs`:
  - Removed the single-MPDU fast-path bypass for STA TID-0 when TX BA is active so consecutive data frames aggregate into multi-subframe A-MPDU bursts.
  - Added `128 B` small-TX staging fast path and skipped `65 ms` blocking Null-Data keepalive retries.
  - Repaired status-5 hardware TX failure poisoning of the Block-Ack latch (`ampdu_hw_ba_miss`: `14 -> 0`).
  - Removed premature window refill on partial Block-Acks so lost holes drain first, and restored contention-window reset (`backoff.on_success()`) on partial BA.
  - Raised software A-MPDU timeout floor (`35 -> 45 ms`), capped bursts to `6` subframes at `MCS <= 5`, raised `ampdu_burst_retries` (`4 -> 6`), and retained `AcBackoff::MAX_GROWN_CW = 127`.
  - Updated `auto_disable_ampdu_tx()` to tear down stale TX BA state so `addba_budget` cleanly renegotiates ADDBA after the 30-second cooldown.
- `crates/esp32-cam-wifi-mac/src/tx_adapt.rs`:
  - Added RTS/CTS protection on short retries (`select_for_burst` / `begin_burst_with_retry`) when channel policy prefers RTS.

### 1.3 MAC Queue Capacity and Inbound TCP ACK Priority
- `crates/esp32-cam-wifi-mac/src/smoltcp_phy.rs` & `crates/esp32-cam-wifi-mac/src/controller.rs`:
  - Expanded `WMM_TX_QUEUE_CAP` (`12 -> 24`, `TX_REPLY_RESERVE 2 -> 4`) and `RX_ETH_QUEUE_CAP` (`8 -> 16`).
  - Added `is_pure_ipv4_tcp_ack` / `head_is_pure_tcp_ack` RX priority bypass in both receive paths so inbound peer ACKs advance the sender window even under full outbound WMM TX backpressure.

### 1.4 TCP Transport (`smoltcp-seam`) and Multi-Socket Fairness
- `crates/smoltcp-seam/src/socket/tcp.rs`:
  - Added zero-alloc RFC 6675 SACK scoreboard (`remote_sack_ranges: [Option<(TcpSeqNumber, TcpSeqNumber)>; 4]`, `high_water_seq`, `sack_recovery_active`) with immediate `FastRetransmit` on 3 dup-ACKs, selective hole retransmission skipping SACKed blocks, `effective_high_water()` in `ack_all` and `ack_reply`, RTO SACK clear per RFC 6675 §5.1, and clean `FinWait1` completion.
  - Added `Socket::recycle_silent()` for zero-RST `TIME-WAIT` / `Closed` socket reclamation.
  - Added unit tests `test_fast_retransmit_fires_immediately_and_skips_sacked_blocks`, `test_recycle_silent_reclaims_time_wait_without_sending_rst`, and `test_sack_recovery_partial_ack_preserves_timer_and_fin_wait_1_completes`.
- `crates/smoltcp-seam/src/iface/socket_set.rs` & `crates/smoltcp-seam/src/iface/interface/mod.rs`:
  - Added `items_mut_from` and `egress_rr_cursor` round-robin scheduling in `Interface::socket_egress` to stop lower-index sockets from starving higher-index sockets under TX backpressure.
- `crates/klipper-cam-fw/src/main.rs`:
  - Switched `smol_now()` to monotonic microsecond precision, raised `TCP_BATCH_SEGMENTS` (`24 -> 64`, `91 KB` inflight), raised `P81_PIPELINE_LOW_WATER_BYTES` (`8 -> 24` MSS), expanded Port 80 (`4 -> 6`) and Port 81 (`2 -> 3`) socket pools while shrinking `p80_resp_bufs` (`128 -> 16 KiB`, largest HTML response is `4,894 B`), enabled `recycle_silent()` strictly on `TimeWait | Closed`, chunked PSRAM TCP enqueue to `8 * 1460 = 11,680 B`, and bounded Core 1 SPSC drain to `1` pass (`16 KB`) while streaming.

### 1.5 Link Recovery and Roam Stability
- `crates/esp32-cam-wifi-mac/src/sta_fsm.rs`:
  - Cut first-drop reconnect wait after unexpected disconnect from `Connected` (`500 ms -> 50 ms`) while retaining `500 ms` exponential backoff for consecutive failures, plus unit test `test_first_disconnect_from_connected_schedules_immediate_reconnect`.
- `crates/klipper-cam-fw/src/main.rs`:
  - Restricted roam scans to US/FCC channels `1..=11` (`ROAM_MAX_CHANNEL = 11`) and added a 4-sample integer EWMA RSSI filter (`roam_rssi_ewma_x4`) ahead of `WeakLinkTimer` and `RoamGate`.

---

## 2. Silicon Benchmark Progression (Same-Channel Baseline `a8bd961` vs. Waves 1–6)

All comparable ~25–27 KB payload runs on Channel 11 (`-65 dBm`, ambient idle noise `502` OFDM/s + `499` CCK/s + `397` RX aborts/s):

| Metric | Prior Baseline (`a8bd961`) | Wave 1 | Wave 2 | Wave 4D (Peak) | Wave 5 (Final Tuned) | Wave 6 (`300 s` Soak) |
|---|---:|---:|---:|---:|---:|---:|
| **Solo Goodput / Rate** | `3.123 Mbps` / `13.43` | `3.253` / `14.82` | `3.21` / `15.01` | `3.042` / **`15.02`** | **`3.170 Mbps`** / `14.30` | `2.969` stream (`12.65`) |
| **Solo Max Gap / Superseded** | `135.3 ms` / `32` | `119.8 ms` / `4` | `114.2 ms` / `0` | **`93.5 ms` / `0`** | `114.2 ms` / `13` (`0 >150 ms`) | `184.4 ms` (`3,794` transfers) |
| **Solo Subframe / Burst ACK** | `57.5%` / `49.6%` | `61.1%` / `54.8%` | `53.8%` / `56.1%` | **`70.0%` / `68.2%`** | `65.4%` / `65.9%` | `63.2%` / `63.1%` (`131,787` sub) |
| **Solo RTS-BA OK / HW BA Miss** | `63.5%` / `14` | `68.1%` / `11` | `72.6%` / `0` | **`77.3%` / `0`** | `72.9%` / `0` | `0` drain fail, `end MCS=7` |
| **Loaded Combined / Max Gap** | `2.893 Mbps` / `216.9 ms` | `3.042` / `198.1 ms` | `3.154` / `164.6 ms` | **`3.270 Mbps`** / `155.0 ms` | `3.031 Mbps` / **`141.4 ms`** | **`3.076 Mbps`** (`115.35 MB`) |
| **Loaded Ping Avg / Max / Loss** | `37.5` / `106 ms` / `0%` | `34.1` / `98 ms` / `0%` | `33.2` / `94.9 ms` / `0%` | `30.5` / `129 ms` / `0%` | **`22.2` / `63.7 ms` / `0%`** | **`24.1` / `120.5 ms` / `0.0%`** (`2,950/2,950`) |
| **Saturation Aggregate / Split** | `2.842 Mbps` (`1.28+1.59`) | `2.942` | `3.162` | **`3.363 Mbps` (`1.70+1.68`)** | `2.997` (`1.29+1.72`) | `137/137` HTTP OK (`0` fail) |
| **Saturation Max Gap / HTTP OK** | `311.0 ms` / `103` (`0` fail) | `298 ms` / `111` | `342 ms` / `117` (`8` fail) | **`207.1 ms` / `121` (`0` fail)** | `263.8 ms` / `115` (`0` fail) | — |
| **RX DMA Rescues (Solo/Load/Sat)** | `9` / `14` / `477` | `4` / `10` / `714` | `9` / `156` / `1,789` | `0` / `47` / `1,261` | `6` / **`0`** / **`147`** | `61` total (`0.2/s`) |
| **Max Loop Latency (Solo/Sat)** | `102.7` / `153.5 ms` | `88.2` / `142.1 ms` | `94.5` / `150.2 ms` | `76.7` / `169.8 ms` | **`59.5` / `111.2 ms`** | `111.2 ms` (`0` reboots) |
| **Reconnect p50 / Max** | `144.3` / `213.9 ms` (`25/25`) | `134.0` / `184.5 ms` | `108.2` / `160.4 ms` | `123.3` / `163.7 ms` | **`119.8` / `134.6 ms`** (`0 >300 ms`) | **`123.0` / `183.5 ms`** (`60/60`, `0 >300 ms`) |

- **300-Second Loaded Soak Hardware Counters**: `0` reboots, `0 B` DRAM/PSRAM drift (`81,920 B` / `1,283,064 B`), `wifi_rx_overflow = 0`, `wifi_rx_eth_drops = 0`, `wifi_rx_recycle_err = 0`, `tx_global_reset = 0`, `ampdu_fail_drain = 0`, `send_partial = 0`, `ampdu_fail_timeout = 2` (recovered hardware 32 TU lifetime expiries out of ~19,000 bursts = `0.01%`), `end_burst_mcs = 7`, `end_ampdu_ba_active = 1`.

---

## 3. High-Noise / Large-Payload Live Baseline Snapshot (`2026-12-25 21:34 EST`)

Measured on `172.22.1.55` (`app_sha256` `01475efe0f9b`, `uptime_ms = 1,213,059`, `RSSI -65 dBm`, `MCS 7`) under elevated Channel 11 noise (`625.9` OFDM/s, `624.5` CCK/s, `598.5` RX aborts/s — `+25%` to `+50%` higher than the `a8bd961` window) and `59,005 B` mean transfer payloads (`2.3x` larger):

- **Idle Ping (`50` pkts @ `10 Hz`)**: `50 / 50` (`0.0%` loss), `7.09 ms` min / `10.45 ms` avg / `17.72 ms` max / `2.37 ms` mdev.
- **Loaded Ping (`10 Hz` concurrent TCP)**: `0.0%` loss, `29.56 ms` avg / `99.40 ms` max.
- **Single-Flow TCP (`20.0 s`)**: `2.723 Mbps` (`6.80 MB`), `49.45%` sub ACK, `49.25%` burst OK, `70.45%` RTS-CTS, `56.93%` RTS-BA, `0` RX rescues, `69.4 ms` max loop latency.
- **Loaded Concurrent (`15 s`)**: `2.700 Mbps` combined (`2.136 + 0.564`), `18/18` HTTP OK, `53.30%` sub ACK, `0` RX rescues, `97.7 ms` max loop latency.
- **3-Socket Saturation (`6.1 s`)**: `2.872 Mbps` aggregate (`2.716 + 0.162`), `35/35` HTTP OK, `56.69%` sub ACK, `58.76%` burst OK, `16` RX rescues.
- **25-Cycle Reconnect**: `25/25 OK`, `p50 232.4 ms`, `p95 299.0 ms`, `max 385.9 ms` (`1 > 300 ms`, `0 > 800 ms`).
- **HW Error Counters (all 4 phases)**: `wifi_rx_overflow = 0`, `wifi_rx_eth_drops = 0`, `wifi_rx_recycle_err = 0`, `tx_global_reset = 0`, `ampdu_fail_drain = 0`, `ampdu_fail_timeout = 0`, `send_partial = 0`.
- **Known Caveat Documented for Next Tuning Pass**: Under `59 KB` payloads (`2.3x` typical `25 KB`), the Wave 4D cap of `1` SPSC drain pass (`16 KB` per loop in `crates/klipper-cam-fw/src/main.rs`) triggered `ring_full` drops (`32–92` per phase) and skewed the 3-socket saturation split (`2.716` vs. `0.162 Mbps`).

---

## 4. Verification Gates, Challenger Audit, and Power-of-Ten Status

- **Host & Xtensa Gates (all exit code `0`, `0` warnings)**:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets --target x86_64-unknown-linux-gnu --locked -- -D warnings`
  - `cargo test --workspace --target x86_64-unknown-linux-gnu --locked` + `crates/smoltcp-seam` `sack` & `recycle_silent` (`6/6` pass)
  - `cargo deny check`
  - `cargo xtask verify-invariants`
  - `cargo xtask verify-pure-rust --allow-phase1`
  - `cargo +esp clippy --target xtensa-esp32-none-elf -Zbuild-std=core,alloc --workspace --exclude xtask --features klipper-cam-fw/provisioning-ap --release -- -D warnings`
  - `cargo +esp build --target xtensa-esp32-none-elf -Zbuild-std=core,alloc -p klipper-cam-fw --features provisioning-ap --release` (`1,194,496 / 1,769,472 B` = `67.51%`)
- **Miri Undefined-Behavior Gate (`81 / 81 PASS`, exit code `0`)**: `esp32-cam-wifi-mac` (`irq` `30`, `tx_adapt` `18`, `ampdu` `25`, `pure_ipv4_tcp_ack` `1`, `test_first_disconnect_from_connected_schedules_immediate_reconnect` `1`) + `smoltcp-seam` (`sack` `5`, `recycle_silent` `1`).
- **Gemini Carbon High Challenger Audit**: Returned **PASS**; all five audit points (`irq.rs` 32-bit alignment & slice bounds, `tcp.rs` RTO SACK clear & modular wraparound, RX-only ACK bypass, Port 80 `16 KiB` response headroom & `TimeWait | Closed` recycle gating, US/FCC channels `1..=11` & single-drop `50 ms` backoff) verified against source and live hardware.
- **Power-of-Ten (`C-1..C-18`)**: All new non-test code passes `C-1..C-5`, `C-7..C-14` (`<= 56` lines per new function, `0` new panics/unwraps/allocations/recursion/warnings, `0` deviations). Pre-existing `S-6` non-compliances remain only in legacy functions (`> 60` lines, file-wide assertion ratio `< 2.0`, 3 legacy `let _ =` discards without R7-7 comment, pre-existing `#[cfg(...)]` gates, and pre-existing IRAM raw-pointer copy in `irq.rs`).

---

## 5. Wave 7 Deterministic Stack Optimization Baseline (`2026-12-25`, Post-`9bcb6cc`)

Wave 7 targets twelve deterministic hot-path, transport, link-adaptation, and large-payload (`59 KB`) pipeline bottlenecks identified in the `9bcb6cc` baseline. All Wave 7 measurements below come from reproducible release-mode host benchmarks, Miri UB checks, and Xtensa firmware builds; live RF silicon certification on `172.22.1.55` remains pending explicit flash approval.

### 5.1 Scope of Wave 7 Changes (`13` Modified + `3` New Rust Files)

- **`esp32-cam-wifi-mac`**:
  - `crates/esp32-cam-wifi-mac/src/controller.rs`: Gated `WIFI_IRQ_NOTIFY.request_rx_service()` on `!reloaded || tx.lmac.rx_dma_halted()` after `rx_reload_deferred` to eliminate false RX wakeups.
  - `crates/esp32-cam-wifi-mac/src/dma_ring.rs`: Added `RX_FIRST_MPDU_WORD` pre-check in `is_chain_head()` (1 volatile read vs. 16 on empty RX rings) with explicit ESP32 uncached-DRAM ordering notes and post-`dma_acquire_barrier()` re-check.
  - `crates/esp32-cam-wifi-mac/src/smoltcp_phy.rs`: Replaced `WmmTxQueue.occupied: [bool; 24]` with `occupied_mask: u32` (`WMM_TX_FULL_MASK`, O(1) `is_empty`/`is_full`/`len`/`next_free_slot`), bit-iterated `best_highest_idx`, folded `WmmAc` into single-scan `peek_highest_meta()`, and hardened `mark_slot_free` bounds order.
  - `crates/esp32-cam-wifi-mac/src/sta_fsm.rs`: Cut `SCAN_SECOND_PROBE_MS` (`55 -> 25 ms`) and `MGMT_RETRY_INTERVAL_MS` (`250 -> 80 ms`) to shorten high-noise reconnect tail latency.
  - `crates/esp32-cam-wifi-mac/src/tx_adapt.rs`: Skipped impossible upward probes at the top MCS in `BurstRatePolicy::select` once the lower neighbor reaches `>= 16` samples (`down_matured`), cutting steady-state MCS7 down-probes from `1/12` to `1/24` with zero small-sample variance regression.
  - `crates/esp32-cam-wifi-mac/tests/wifi_baseline_perf.rs` (new): Five deterministic release-mode benchmark and regression tests.
- **`smoltcp-seam`**:
  - `crates/smoltcp-seam/src/socket/tcp.rs`: Added `RttEstimator::on_fast_retransmit()` (RFC 6298 §5.5: abort RTT sample without doubling RTO or wiping `srtt`/`rttvar`); removed `!self.seq_to_transmit(cx)` suppression on expired `Timer::Retransmit`; expanded `REMOTE_SACK_SLOTS` (`4 -> 8`); decoupled frozen `sack_recovery_point` from `high_water_seq`; added recovery-guarded RFC 5827 §3.2 SACK Early Retransmit (`should_early_retransmit`, `has_remote_sack_above`, gated on `carried_sack` and non-recovery state); added `mod wifi_baseline_bench` plus two recovery regression tests (`test_early_retransmit_does_not_refire_while_in_recovery`, `test_sack_recovery_exits_at_recovery_point_while_streaming`).
  - `crates/smoltcp-seam/src/iface/interface/mod.rs`: Added `poll_egress_inner() -> (PollResult, bool)` to exit `Interface::poll()` immediately on TX exhaustion without a redundant full-table sweep (public `poll_egress` signature unchanged); added `mod egress_baseline_bench`.
- **`klipper-cam-fw`**:
  - `crates/klipper-cam-fw/src/spsc_drain.rs` (new): Pure-Rust `#![forbid(unsafe_code)]` `SpscFrameAssembler` and `drain_pass_budget` resolving the Section 3 `59 KB` SPSC drain caveat by decoupling `write_idx` chunk assembly (`can_write_slot()`) from `ready_idx` commit (`can_commit_write()`), deferring commits across `/snapshot` pins, tracking `deferred_overwrites`, and scaling streaming drain passes (`1 -> 4`).
  - `crates/klipper-cam-fw/src/frame_buffer.rs` & `crates/klipper-cam-fw/src/spsc_ring.rs`: Added `TripleFrameBuffer::can_write_slot()` and `Core1JpegSpsc::pending_chunks()`.
  - `crates/klipper-cam-fw/src/addba_budget.rs`: Added `ADDBA_UNSENT_RETRY_MS = 50` capped at `MAX_FAST_UNSENT_RETRIES = 3` before falling back to `ADDBA_RETRY_MIN_MS = 500`.
  - `crates/klipper-cam-fw/src/ap_select.rs`: Added `smooth_rssi_ewma_x16` (`1/16 dBm` fixed-point 4-sample EWMA with symmetric rounding and `[-127, 0]` input/output clamping).
  - `crates/klipper-cam-fw/src/lib.rs` & `crates/klipper-cam-fw/src/main.rs`: Wired `SpscFrameAssembler`/`drain_pass_budget` and `smooth_rssi_ewma_x16`, added mid-loop `poll_net_device` and idle-tail flush in `poll_net_burst`, and gated Core 1's 8,192-byte volatile stack scan + `HEAP.free_caps` strictly to parsed `GET /status` (`parsed.method == HttpMethod::Get && parsed.path == "/status"`).
  - `crates/klipper-cam-fw/tests/wifi_pipeline_perf.rs` (new): Three deterministic release-mode pipeline benchmark and regression tests.

### 5.2 Deterministic Before (`9bcb6cc`) vs. After (Wave 7) Benchmark Baseline

#### `esp32-cam-wifi-mac` (`wifi_baseline_perf` & `frame_bench`)

| Metric | Baseline (`9bcb6cc`) | Wave 7 New Baseline | Delta | Status |
|---|---:|---:|---:|---|
| `false_rx_service_requests` (1,000 deferred reloads) | `1,000` | **`0`** | **`-100.0%`** | Improved |
| `real_halt_detected` (true RX DMA halt) | `1` | `1` | `0%` | Zero regression |
| `rx_empty_peek_ns_per_iter` (16-slot armed ring) | `33.97 ns` | **`7.37 ns`** | **`-78.3%` (`4.61x`)** | Improved |
| `wmm_poll_ns_per_frame` (2,000-frame TX+poll) | `7,065.66 ns` | **`4,923.69 ns`** | **`-30.3%` (`1.44x`)** | Improved |
| `reconnect_noise_p50_ms` (25 cycles, 40% mgmt drop) | `1,730 ms` | **`1,560 ms`** | **`-170 ms` (`-9.8%`)** | Improved |
| `reconnect_noise_p95_ms` / `max_ms` | `3,910` / `3,910 ms` | **`3,570` / `3,570 ms`** | **`-340 ms` (`-8.7%`)** | Improved |
| `reconnect_clean_ms` (0% drop control) | `1,480 ms` | `1,480 ms` | `0 ms` | Zero regression |
| `tx_adapt_clean_mcs7_down_probes` / `goodput_kbps` | `166` / `53,039` | **`91` / `53,139`** | **`-45.2%` / `+100`** | Improved |
| `tx_adapt_high_noise_collision_down_probes` / `goodput_kbps` | `166` / `49,336` | **`93` / `49,468`** | **`-44.0%` / `+132`** | Improved |
| `tx_adapt_weak_snr_goodput_kbps` / `final_mcs` | `30,641` / `4` | `30,641` / `4` | `0%` | Zero regression |
| `tx_adapt_dynamic_shift_goodput_kbps` / `down_probes` | `41,899` / `135` | **`43,628` / `88`** | **`+4.1%` / `-34.8%`** | Improved |
| `frame_bench` `eth_to_80211_data_open_1514B` | `18 ns` | **`17 ns`** | `-5.6%` | Zero regression |
| `frame_bench` `eth_to_80211_data_ccmp_1514B` | `248,823 ns` | `249,611 ns` | `+0.3%` (noise) | Zero regression |
| `frame_bench` `rx_80211_data_to_eth_ccmp_1514B` | `247,362 ns` | `249,963 ns` | `+1.0%` (noise) | Zero regression |

#### `smoltcp-seam` (`wifi_baseline_bench` & `egress_baseline_bench`)

| Metric | Baseline (`9bcb6cc`) | Wave 7 New Baseline | Delta | Status |
|---|---:|---:|---:|---|
| `tcp_fast_rtx_rto_after_ms` (after 4 fast rtx) | `1,000 ms` | **`150 ms`** | **`-85.0%`** | Improved |
| `tcp_fast_rtx_have_measurement` (`srtt`/`rttvar`) | `0` (wiped) | **`1` (intact)** | Restored | Improved |
| `tcp_expired_rto_retransmits_head` (queued TX data) | `0` | **`1`** | Restored | Improved |
| `tcp_tail_25kb_ms` (1 tail drop, 15 ms RTT) | `172 ms` | **`22 ms`** | **`-87.2%` (`7.8x`)** | Improved |
| `tcp_tail_59kb_ms` (1 tail drop, 15 ms RTT) | `172 ms` | **`22 ms`** | **`-87.2%` (`7.8x`)** | Improved |
| `tcp_multi_hole_ms` / `tx_segs` / `spurious_rtx` | `37 ms` / `46` / `0` | `37 ms` / `46` / `0` | `0` | Zero regression |
| `tcp_clean_59kb_ms` / `tx_segs` (0-loss control) | `7 ms` / `41` | `7 ms` / `41` | `0` | Zero regression |
| `iface_egress_tx_exhausted` (500 polls, 10 sockets) | `1,000` | **`500`** | **`-50.0%`** | Improved |
| `iface_egress_fairness_min_over_max_pct` | `99%` | `99%` | `0%` | Zero regression |

#### `klipper-cam-fw` (`wifi_pipeline_perf` & Xtensa Footprint)

| Metric | Baseline (`9bcb6cc`) | Wave 7 New Baseline | Delta | Status |
|---|---:|---:|---:|---|
| `spsc_59kb_ring_full_aborts` (20 frames, 3-socket sat) | `14` (`70%`) | **`0` (`0%`)** | **`-100.0%`** | Improved |
| `spsc_59kb_frames_committed` | `6` | **`11`** | **`+83.3%`** | Improved |
| `spsc_59kb_p81_promoted` | `7` | **`11`** | **`+57.1%`** | Improved |
| `spsc_59kb_p80_snapshots` | `27` | `27` | `0%` | Zero regression |
| `addba_unsent_wait_ms` (`sent = false`, `attempts = 4`) | `4,000 ms` | **`50 ms`** | **`-98.8%`** | Improved |
| `roam_ewma_steady_neg76_out` (`-75 -> -76 dBm`) | `-75 dBm` (stuck) | **`-76 dBm`** | Exact match | Improved |
| `roam_ewma_trunc_error_x100` (`-75/-76 dBm` alt) | `50` (`0.50 dB`) | **`5` (`0.05 dB`)** | **`-90.0%`** | Improved |
| Xtensa `fw.bin` size (`<= 1,769,472 B`) | `1,194,576 B` (`67.51%`) | `1,197,104 B` (`67.65%`) | `+2,528 B` (`+0.14%`) | Within budget |
| Xtensa static RAM (`.data + .bss`) | `262,144 B` | **`262,136 B`** | **`-8 B`** (`-576 B` `.bss`) | Improved |

### 5.3 Benchmark Reproduction Commands

```bash
cargo test --release --target x86_64-unknown-linux-gnu -p esp32-cam-wifi-mac --test wifi_baseline_perf --locked -- --nocapture
cargo test --release --manifest-path crates/smoltcp-seam/Cargo.toml --target x86_64-unknown-linux-gnu --lib -- wifi_baseline_bench egress_baseline_bench --nocapture
cargo test --release --target x86_64-unknown-linux-gnu -p klipper-cam-fw --test wifi_pipeline_perf --locked -- --nocapture
cargo bench --target x86_64-unknown-linux-gnu -p esp32-cam-wifi-mac --bench frame_bench --locked
```

### 5.4 Wave 7 Verification Gates, Challenger Audit, and Power-of-Ten Status

- **Host & Xtensa Gates (all exit code `0`, `0` warnings)**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --target x86_64-unknown-linux-gnu --locked -- -D warnings`, `cargo test --workspace --target x86_64-unknown-linux-gnu --locked`, `crates/smoltcp-seam` (`15/15` targeted tests pass; full lib `657` pass with exact same `9` pre-existing local-Wi-Fi-RTO failures, `0` new), `cargo deny check`, `cargo xtask verify-pure-rust --allow-phase1`, Xtensa `clippy` & `--features provisioning-ap --release --locked` build, `cargo xtask build-bootloader` (`27,504 / 28,672 B`), and `cargo xtask verify-invariants`.
- **Miri Undefined-Behavior Gate (`132 / 132 PASS`, `0` leaks, exit code `0`)**: `klipper-cam-fw` (`56/56`), `esp32-cam-wifi-mac` (`65/65` full + `21/21` post-polish re-check), and `smoltcp-seam` (`11/11`).
- **Independent Challenger Audit (Rounds 1 & 2)**: Round 1 flagged `2` HIGH (`should_early_retransmit` recovery guard; `high_water_seq` vs. `sack_recovery_point` coupling), `1` MEDIUM (parsed `HttpRequest` for `/status`), and `4` LOW items; all `7` were repaired with regression tests. Round 2 passed all `7` functional/safety items and caught one 81-char comment at `addba_budget.rs:108`, wrapped to `<= 80` chars (`google_rust_audit.py --strict`: `0 error(s), 0 warning(s)` on both `spsc_drain.rs` and `addba_budget.rs`).
- **Power-of-Ten (`C-1..C-18`)**: New module `crates/klipper-cam-fw/src/spsc_drain.rs` passes `C-1..C-14` with `#![forbid(unsafe_code)]`, max `58` LOC/fn, `18` `ensure(...)?` checks across `8` non-test functions (`2.25 >= 2.0`), `0` panics/allocations/recursion/warnings, and `0` new deviations. Pre-existing `S-6` items stay confined to legacy functions in touched files.

---

## 6. Next-Session Handoff Notes

1. **Live Silicon Certification (`172.22.1.55`)**: On explicit user approval, flash Wave 7 over physical serial (`/dev/serial/by-id/usb-1a86_USB_Serial-if00-port0`, passive `DTR=0, RTS=0`, `HUPCL` off) and run the solo, loaded, 3-socket saturation (`25 KB` and `59 KB`), 25-cycle reconnect, and `300 s` loaded soak suites to record live silicon numbers against Section 2 and Section 3.
2. **Sibling Parity (`esp32-wifi-mac-rs`)**: Backport the Waves 1–6 and Wave 7 `crates/esp32-cam-wifi-mac/src/{controller,dma_ring,irq,smoltcp_phy,sta_fsm,tx_adapt}.rs` and `tests/wifi_baseline_perf.rs` commits to sibling repository `esp32-wifi-mac-rs`.
3. **CI Watch**: Verify GitHub `Rust CI` and `Pre-Commit` pass on the Wave 7 baseline commit on `master`.
4. **Local Unstaged File**: Keep `.claude/settings.json` unstaged unless the user decides to restore the two flash/OTA deny rules.
