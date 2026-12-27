# Wi-Fi Stack Throughput and Stability Baseline (`2026-12-25`)

> **Status**: Certified Waves 1–6 live-silicon baseline (`9bcb6cc`, over `a8bd961`) + Wave 7 stack baseline (`130fcc5`) + Wave 8 stack baseline (`d162b97`) + Wave 9 live-silicon baseline (`c325f60` / `894f40d`, sibling `esp32-wifi-mac-rs` `7a4739e`) + **LOCKED IMMUTABLE PERFORMANCE FLOOR: Wave 10 (`2026-12-26`, `33c5292` on `master`, `fw_probe5_zeroshift.bin`, `app_sha256` `290de6ce216f`, active on `172.22.1.55` `ota_0`, locked by explicit user mandate)**.
> **Immutable Floor Snapshots**: [`wifi_performance_floor_silicon.json`](../../benchmarks/wifi_performance_floor_silicon.json) (`target_runtime`, 5 Pareto dimensions, Phases 0–5) & [`wifi_performance_floor_host_glb046.json`](../../benchmarks/wifi_performance_floor_host_glb046.json) (`host_proxy`, 83 `GLB-046` metrics).
> **Hardware Target**: `ESP32-WROVER-DEV` (`172.22.1.55`, MAC `d4:d4:da:5a:e7:3c`, USB `/dev/serial/by-id/usb-1a86_USB_Serial-if00-port0`, passive serial `TIOCMGET=0x0000`, `DTR=0, RTS=0`, `HUPCL` off).
> **Waves 1–6 Live Firmware Binary (`9bcb6cc`)**: `app_sha256` `01475efe0f9b37472439cfed9d9ff0307211228d1d54462e471f7aeee04b4fc9` (`--features provisioning-ap`, `ota_0` @ `0x20000`), image size `1,194,496 / 1,769,472 B` (`67.51%`), `free_dram = 81,920 B`, `free_psram = 1,283,064 B` (`+36.8 KiB` net free PSRAM vs. `a8bd961`).
> **Wave 7 Release Firmware Build (`130fcc5`)**: `--features provisioning-ap --release --locked`, image size `1,197,104 / 1,769,472 B` (`67.65%`, `+2,528 B` vs. `9bcb6cc`), static RAM `.data + .bss = 262,136 B` (`-8 B` net, `-576 B` `.bss`; `text = 1,185,493 B`, `data = 11,496 B`, `bss = 250,640 B`), bootloader `27,504 / 28,672 B`.
> **Wave 8 Release Firmware Build (`d162b97`, Superseded by Wave 9)**: `--features provisioning-ap --release --locked`, image size `1,216,128 / 1,769,472 B` (`68.73%`, `553,344 B` headroom, SHA-256 `cd958e84906ecada177a417bd0a1421106883b88ef07e9bb0a64e1aa070b84ba`), static RAM `.data + .bss = 262,144 B` (`-56 B` `.data`; `text = 1,204,585 B`, `data = 11,440 B`, `bss = 250,704 B`), bootloader `27,504 / 28,672 B`.
> **Wave 9 Live Firmware Binary (`c325f60`, Superseded by Wave 10 Floor)**: `app_sha256` `f1dba962dc9e7d1e04ce1a9cec159e479f61468ec48b0f36a549683fa060a5ed` (secret-free `--features provisioning-ap --release --locked`, `ota_0` @ `0x20000`, full `.bin` SHA-256 `5a028c2b85392398a037d536ac99e1d05abefbb8dd15e709398cf00125804e6c`), image size `1,186,720 / 1,769,472 B` (`67.07%`, `-29,408 B` vs. Wave 8 `d162b97`, `-7,776 B` vs. Waves 1–6 `9bcb6cc`), static RAM `.data + .bss = 262,136 B` (`-8 B` vs. Wave 8; `text = 1,175,225 B`, `data = 11,432 B`, `bss = 250,704 B`), bootloader `27,504 / 28,672 B`, live `free_dram = 81,920 B`, live `free_psram = 1,283,272 B` (`+208 B` vs. `9bcb6cc`).
> **Wave 10 Locked Immutable Floor Binary (`33c5292`, Active on `172.22.1.55`)**: `app_sha256` `290de6ce216fc69120518e57973dbbce031ac896771cc740d072615163e3b2b9` (`--features provisioning-ap --release --locked`, `ota_0` @ `0x20000`, `fw_probe5_zeroshift.bin` full `.bin` SHA-256 `108b2c8e566c531a59494507f1050eac7b5555d476369bef1e46c5931693bce4`), image size `1,186,640 / 1,769,472 B` (`67.06%`, `-80 B` vs. Wave 9), static RAM `.data + .bss = 262,136 B` (`0 B` vs. Wave 9), IRAM `51,056 B`, Flash `.text` `1,042,229 B`, Flash DROM `81,812 B`, `StaMacCore::handle_tx_done_action` @ `0x40155930` (`+0 B`), `StaMacCore::poll_tick` @ `0x4015da28` (`+0 B`), live `free_dram = 81,920 B`, live `free_psram = 1,283,272 B`.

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

## 6. Wave 8 Deterministic Stack Optimization Baseline (`2026-12-26`, Post-`130fcc5`)

Wave 8 targets twelve hot-path crypto, ISR/DMA alignment, A-MPDU/WMM queue, TCP/IP checksum/ring/SACK/egress, and Port 80/81 firmware pipeline bottlenecks on top of `130fcc5`. All Wave 8 measurements below come from reproducible release-mode host benchmarks (`GLB-046` best-of-5 unpreempted gate, `0` regressions, `20` proven improvements), `247/247` Miri UB checks, and Xtensa firmware builds; live RF silicon certification on `172.22.1.55` remains pending explicit flash approval.

### 6.1 Scope of Wave 8 Changes (`18` Modified + `1` New Test File)

- **`esp32-cam-wpa2`**:
  - `crates/esp32-cam-wpa2/src/crypto/aes.rs` & `hash.rs`: Replaced nested-loop `gf256_mul_bs` with straight-line Boyar-Peralta `GF(2^4)^2` constant-time bitsliced `[u32; 8]` S-box and InvS-box (zero LUTs, zero `unsafe`, exhaustive 256-value FIPS-197 unit test), kept state in 8 bitplanes across all rounds, pre-bitsliced `Aes128Key` (`176 B`, `0 B` growth) and `Aes256Key` (`240 B`), added `zeroize_u16s`, and exposed `encrypt_block_raw` / `encrypt_2_blocks_raw`.
  - `crates/esp32-cam-wpa2/src/crypto/ccm.rs`: Pipelined 2-lane fused CTR + CBC-MAC via `encrypt_2_blocks_raw` (`(A_i, X_{i-1} ^ P_i)` on encrypt; `(A_{i+1}, X_{i-1} ^ P_i)` and final `(A_0, X_N)` on decrypt), replaced byte-wise XOR with `u32::from_ne_bytes`/`to_ne_bytes`, and moved working-buffer scrubbing to end-of-frame RAII `CcmWork::drop`.
  - `crates/esp32-cam-wpa2/tests/wpa2_baseline_perf.rs` (new): Deterministic AES-128 key expand/block and 1514B CCMP encrypt/decrypt (pre-expanded and raw key) benchmark and edge-length/tamper regression suite.
- **`esp32-cam-wifi-mac`**:
  - `crates/esp32-cam-wifi-mac/src/irq.rs` & `controller.rs`: Reordered `RawRxSlot` to `{ ctrl, mpdu, len }` (`offset_of!(RawRxSlot, mpdu) % 4 == 0` at offset 20, `size_of == 1624 B`, `0 B` extra DRAM, unlocking 32-bit word copy in `copy_bytes_iram`), added unwind-safe zero-copy `IsrRawRxQueue::pop_with` wired into `poll_inner` and all three ISR scan loops, and guarded `notify_sniffer_and_vendor_ie` behind `promiscuous_enabled || vendor_ie_cb.is_some()`.
  - `crates/esp32-cam-wifi-mac/src/ampdu_tx.rs` & `smoltcp_phy.rs`: Added `TxBaSession::occupied_mask: u64` (O(1) `pending_count()`, direct slot loop for `WIN <= 8`, sparse bitmask loop for `WIN > 8`, exhaustive `init_in_place` field guard) and O(WIN) `copy_frame_from_seq` direct retry copy; replaced `WmmTxQueue` scans with division-free O(1) per-AC rings (`wmm_wrap_add`) and cached `tids`, and encoded drained WMM slots directly into `tx_slot`.
  - `crates/esp32-cam-wifi-mac/tests/wifi_baseline_perf.rs`: Extended with `bench_isr_raw_rx_queue_and_poll`, `bench_tx_ba_session_win8_and_win64`, and `bench_wmm_queued_1460b_drain`.
- **`smoltcp-seam`**:
  - `crates/smoltcp-seam/src/wire/ip.rs`: Rewrote `checksum::data` in 100% safe Rust with alignment peel, `as_chunks::<32>()` 8× `u32::from_ne_bytes` dual `u64` accumulators, and inlined `pseudo_header_v4` (verified bit-exact against 0..=1500B × 4-alignment oracle).
  - `crates/smoltcp-seam/src/storage/ring_buffer.rs` & `assembler.rs`: Replaced `% capacity` divisions with `wrap_add`, eliminated double-index calculation in `enqueue_many_with`, short-circuited empty second passes, and changed `Assembler::iter_data` to `map_while`.
  - `crates/smoltcp-seam/src/socket/tcp.rs`: Skipped `prune_remote_sack_ranges` / `record_remote_sack_ranges` on empty non-SACK ACKs, replaced `O(N^2)` SACK hole scans with single-pass early-exit loops, guarded SACK option emission with `!self.assembler.is_empty()`, and guarded `pre_transmit` with `!self.tx_buffer.is_empty()`.
  - `crates/smoltcp-seam/src/iface/interface/mod.rs`: Added `dispatch_single_socket_burst` for single-active-socket bursts (`active_count == 1 && !exhausted`) while preserving strict round-robin fairness when `active_count >= 2`.
- **`klipper-cam-fw`**:
  - `crates/klipper-cam-fw/src/http.rs`, `lib.rs`, `main.rs`: Added O(1) delimiter-checked `extract_http_status_code` and single-parse Port 80/81 HTTP dispatch (`handle_request_with_flash`), coalesced Port 81 frame-boundary refills before `poll_net_burst`, hoisted Port 80 `poll_net_burst`, moved PSRAM `FW_STATS` reads to `sync_wifi_fw_stats` (100 ms + disconnect edge + unconditional `GET /status`), and deleted dead `cached_wifi_rssi`.
  - `crates/klipper-cam-fw/src/spsc_drain.rs` & `main.rs`: Added `SpscFrameAssembler::has_pending_commit()` idle short-circuit in `drain_core1_spsc_to_triple` and reduced `write_slot_mut()` to one lookup per chunk (`19 / 9 = 2.11 >= 2.0` `ensure` density, `#![forbid(unsafe_code)]`, `google_rust_audit.py --strict` `0` errors / `0` warnings).
  - `crates/klipper-cam-fw/tests/wifi_pipeline_perf.rs`: Extended with `bench_http_p80_dispatch_parse_overhead` and `bench_spsc_idle_poll_and_60kb_assembly`.

### 6.2 Deterministic Before (`130fcc5`) vs. After (Wave 8) Benchmark Baseline

#### `esp32-cam-wpa2` (`wpa2_baseline_perf` & `frame_bench`)

| Metric | Baseline (`130fcc5`) | Wave 8 New Baseline | Delta | Status |
|---|---:|---:|---:|---|
| `aes128_key_expand_ns` | `1,338.06 ns` | **`299.35 ns`** | **`-77.6%` (`4.47x`)** | Improved |
| `aes128_encrypt_block_ns` | `1,357.37 ns` | **`317.20 ns`** | **`-76.6%` (`4.28x`)** | Improved |
| `ccmp_1514b_enc_with_key_ns` | `259,786.13 ns` | **`31,936.85 ns`** | **`-87.7%` (`8.13x`)** | Improved |
| `ccmp_1514b_dec_with_key_ns` | `258,002.92 ns` | **`32,655.13 ns`** | **`-87.3%` (`7.90x`)** | Improved |
| `ccmp_1514b_enc_raw_ns` | `261,866.49 ns` | **`32,598.12 ns`** | **`-87.6%` (`8.03x`)** | Improved |
| `ccmp_1514b_dec_raw_ns` | `262,660.79 ns` | **`33,062.81 ns`** | **`-87.4%` (`7.94x`)** | Improved |
| `frame_bench` `eth_to_80211_data_ccmp_1514B` | `259,609 ns` | **`33,417 ns`** | **`-87.1%` (`7.77x`)** | Improved |
| `frame_bench` `rx_80211_data_to_eth_ccmp_1514B` | `254,093 ns` | **`33,072 ns`** | **`-87.0%` (`7.68x`)** | Improved |
| `frame_bench` `eth_to_80211_data_open_1514B` | `18 ns` | `18 ns` | `0.0%` | Zero regression |

#### `esp32-cam-wifi-mac` (`wifi_baseline_perf`)

| Metric | Baseline (`130fcc5`) | Wave 8 New Baseline | Delta | Status |
|---|---:|---:|---:|---|
| `isr_rx_push_pop_1460b_ns_per_frame` | `56.12 ns` | **`47.74 ns`** | **`-14.9%` (`1.18x`)** | Improved |
| `offset_of!(RawRxSlot, mpdu) % 4` (`1,624 B`) | `2` (misaligned) | **`0` (4B aligned)** | Unlocks 32-bit IRAM copy | Improved |
| `tx_ba_win64_ns_per_cycle` | `713.73 ns` | **`337.30 ns`** | **`-52.7%` (`2.12x`)** | Improved |
| `wmm_poll_ns_per_frame` | `5,052.04 ns` | **`4,739.07 ns`** | **`-6.2%` (`1.07x`)** | Improved |
| `wmm_queued_1460b_ns_per_frame` | `5,080.67 ns` | **`4,739.77 ns`** | **`-6.7%` (`1.07x`)** | Improved |
| `rx_empty_peek_ns_per_iter` (untouched control) | `7.07 ns` | `7.07 ns` | `0.0%` | Zero regression |
| All Wave 7 MAC / reconnect / 16 `tx_adapt` controls | Exact match | Exact match | `0%` | Zero regression |

#### `smoltcp-seam` (No-Log CPU Timings)

| Metric | Baseline (`130fcc5`) | Wave 8 New Baseline | Delta | Status |
|---|---:|---:|---:|---|
| `nolog_checksum_1460b_ns_per_seg` | `200.61 ns` | **`65.32 ns`** | **`-67.4%` (`3.07x`)** | Improved |
| `nolog_pseudo_hdr_v4_ns_per_call` | `5.165 ns` | **`2.587 ns`** | **`-49.9%` (`2.00x`)** | Improved |
| `nolog_ring_buf_24k_ns_per_cycle` | `33.76 ns` | **`20.87 ns`** | **`-38.2%` (`1.62x`)** | Improved |
| `nolog_ring_buf_16k_ns_per_cycle` | `33.94 ns` | **`21.41 ns`** | **`-36.9%` (`1.59x`)** | Improved |
| `nolog_tcp_inorder_ack_ns_per_ack` | `42.55 ns` | **`24.40 ns`** | **`-42.7%` (`1.74x`)** | Improved |
| `nolog_tcp_sack_hole_scan_ns_per_call` | `37.38 ns` | **`9.25 ns`** | **`-75.3%` (`4.04x`)** | Improved |
| `nolog_iface_single_burst_socket_checks` | `110` | **`10`** | **`-90.9%` (`11.0x`)** | Improved |
| `nolog_iface_single_burst_ns_per_burst` | `3,920.19 ns` | **`2,499.71 ns`** | **`-36.2%` (`1.57x`)** | Improved |
| `nolog_iface_egress_ns_per_poll` | `8,336 ns` | **`5,490 ns`** | **`-34.1%` (`1.52x`)** | Improved |
| `nolog_iface_dual_burst_fairness_pct` / `egress_fairness` | `100%` / `99%` | `100%` / `99%` | `0%` | Zero regression |

#### `klipper-cam-fw` (`wifi_pipeline_perf` & Xtensa Footprint)

| Metric | Baseline (`130fcc5`) | Wave 8 New Baseline | Delta | Status |
|---|---:|---:|---:|---|
| Port 80 HTTP dispatch (`3x` parse vs `1x` parse) | `2,077.68 ns` | **`1,001.51 ns`** | **`-51.8%` (`2.07x`)** | Improved |
| `spsc_idle_poll_ns` | `2.56 ns` | **`2.45 ns`** | **`-4.3%`** | Improved |
| `spsc_60kb_asm_ns_per_frame` | `1,826.26 ns` | **`1,800.93 ns`** | **`-1.4%`** | Improved |
| All Wave 7 SPSC / ADDBA / roam EWMA metrics | Exact match | Exact match | `0%` | Zero regression |
| Xtensa `fw.bin` (`<= 1,769,472 B`) | `1,197,104 B` (`67.65%`) | `1,216,128 B` (`68.73%`) | `+19,024 B` (`+1.08%`) | Within budget (`553 KiB` free) |
| Xtensa static RAM (`.data + .bss`) | `262,136 B` | `262,144 B` | `+8 B` (`-56 B` `.data`) | Identical to `9bcb6cc` |
| Pure-Rust bootloader (`<= 28,672 B`) | `27,504 B` | `27,504 B` | `0 B` | Within budget |

### 6.3 Wave 8 Benchmark Reproduction Commands

```bash
cargo test --release --target x86_64-unknown-linux-gnu -p esp32-cam-wpa2 --test wpa2_baseline_perf --locked -- --nocapture --test-threads=1
cargo test --release --target x86_64-unknown-linux-gnu -p esp32-cam-wifi-mac --test wifi_baseline_perf --locked -- --nocapture --test-threads=1
cargo bench --target x86_64-unknown-linux-gnu -p esp32-cam-wifi-mac --bench frame_bench --locked
cargo test --release --manifest-path crates/smoltcp-seam/Cargo.toml --target x86_64-unknown-linux-gnu --no-default-features --features "std medium-ethernet medium-ip proto-ipv4 proto-ipv6 proto-dhcpv4 socket-tcp socket-udp socket-dhcpv4 socket-raw socket-icmp multicast auto-icmp-echo-reply" --lib -- checksum_baseline_bench ring_baseline_bench wifi_baseline_bench egress_baseline_bench --nocapture --test-threads=1
cargo test --release --target x86_64-unknown-linux-gnu -p klipper-cam-fw --test wifi_pipeline_perf --locked -- --nocapture --test-threads=1
```

### 6.4 Wave 8 Verification Gates, Challenger Audit, and Power-of-Ten Status

- **Host & Xtensa Gates (all exit code `0`, `0` compiler warnings)**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --target x86_64-unknown-linux-gnu --locked -- -D warnings`, `cargo test --workspace --target x86_64-unknown-linux-gnu --locked` (`1,828/1,828` pass), `crates/smoltcp-seam` (`19/19` targeted pass; `663` pass with exact `9` prior local-RTO fails, `0` new), `cargo deny check`, `cargo xtask verify-pure-rust --allow-phase1`, `google_rust_audit.py --strict` (`0` errors / `0` warnings on `spsc_drain.rs`, `aes.rs`, `ccm.rs`, `hash.rs`), Xtensa `clippy` & `--features provisioning-ap --release --locked` build (`1,216,128 B`), `cargo xtask build-bootloader` (`27,504 B`), and `cargo xtask verify-invariants` (`8/8 PASS`).
- **Miri Undefined-Behavior Gate (`247 / 247 PASS`, `0` UB, `0` leaks)**: `esp32-cam-wpa2` (`25/25`), `esp32-cam-wifi-mac` (`46/46`), `smoltcp-seam` (`39/39` non-bench), and `klipper-cam-fw` (`137/137`).
- **Independent Challenger Audit**: Returned `0` HIGH, `1` MEDIUM, `5` LOW, **PASS** across all core subsystems. Every finding (`sync_wifi_fw_stats` on disconnect edge & `GET /status`, dead `cached_wifi_rssi` removal, `extract_http_status_code` delimiter check, `<= 80`-char comments, `encrypt_*_raw` doc note, and `TxBaSession::init_in_place` exhaustive field guard) was repaired and re-verified.
- **Power-of-Ten (`C-1..C-18`)**: `crates/klipper-cam-fw/src/spsc_drain.rs` passes `C-1..C-14` (`#![forbid(unsafe_code)]`, max `<= 60` LOC/fn, `19 / 9 = 2.11 >= 2.0` `ensure` density, `0` new deviations); prior `S-6` items remain confined to legacy modules.

---

## 7. Wave 9 Wi-Fi Stack Optimization & Live Silicon Baseline (`2026-12-26`, `c325f60`)

Wave 9 targets CPU, memory-copy, and footprint overhead across all four layers with zero new `unsafe` code, zero key RAM growth, and `-29,408 B` smaller flashed Xtensa binary size (`1,186,720 B` on `c325f60`, `67.07%` of `1,769,472 B`; pre-commit `fw_wave9.bin` `1,186,768 B`, `-29,360 B`; static DRAM `262,136 B`, `-8 B`). Commit `c325f60` sits on `master` (pushed to `origin/master`), and synced sibling `esp32-wifi-mac-rs` commit `7a4739e` sits on `main` (pushed to `origin/main`).

### 7.1 `GLB-046` Best-of-5 Highlights (`35` Improved, `0` Regressed / `83` Metrics)

| Layer & Metric | Baseline (`d162b97`) | Wave 9 New Baseline | Delta | Speedup |
|---|---:|---:|---:|---:|
| `esp32-cam-wpa2`: `ccmp_encrypt_frame_1514b_ns` | `65,172.39 ns` | **`27,935.52 ns`** | **`-57.14%`** | **`2.33x`** |
| `esp32-cam-wpa2`: `ccmp_1514b_dec_with_key_ns` | `33,365.59 ns` | **`27,203.16 ns`** | **`-18.47%`** | **`1.23x`** |
| `esp32-cam-wpa2`: `ccmp_1514b_enc_with_key_ns` | `32,191.72 ns` | **`27,458.68 ns`** | **`-14.70%`** | **`1.17x`** |
| `esp32-cam-wpa2`: `aes128_encrypt_block_ns` / `key_expand` | `315.42` / `306.75 ns` | **`273.12` / `271.02 ns`** | **`-13.4%` / `-11.7%`** | **`1.15x` / `1.13x`** |
| `esp32-cam-wifi-mac`: `sta_idle_receive_ns_per_poll` | `4.79 ns` | **`1.11 ns`** | **`-76.83%`** | **`4.32x`** |
| `esp32-cam-wifi-mac`: `rx_ba_idle_flush_ns` / `ooo` / `inorder` | `6.15` / `67.54` / `6.27 ns` | **`1.79` / `37.94` / `3.80 ns`** | **`-70.9%` / `-43.8%` / `-39.4%`** | **`3.44x` / `1.78x` / `1.65x`** |
| `esp32-cam-wifi-mac`: `tx_adapt_full_ba_ns_per_burst` | `30.94 ns` | **`24.51 ns`** | **`-20.78%`** | **`1.26x`** |
| `esp32-cam-wifi-mac`: `frame_bench_*_ccmp_1514B` (TX / RX) | `33,545` / `32,964 ns` | **`27,712` / `27,446 ns`** | **`-17.4%` / `-16.7%`** | **`1.21x` / `1.20x`** |
| `esp32-cam-wifi-mac`: `wmm_queued_1460b_ns_per_frame` | `5,112.05 ns` | **`4,736.21 ns`** | **`-7.35%`** | **`1.08x`** |
| `smoltcp-seam`: `tcp_inorder_rx_1460b_ns_per_seg` | `53.82 ns` | **`49.67 ns`** | **`-7.70%`** | **`1.08x`** |
| `smoltcp-seam`: `iface_single_burst` / `iface_egress` | `2,458.13` / `5,470 ns` | **`2,277.10` / `5,146 ns`** | **`-7.36%` / `-5.92%`** | **`1.08x` / `1.06x`** |
| `klipper-cam-fw`: `http_status_json` / `http_control_json` | `947.91` / `208.73 ns` | **`568.28` / `177.02 ns`** | **`-40.05%` / `-15.19%`** | **`1.67x` / `1.18x`** |
| Xtensa flashed `klipper-cam-fw.bin` (`c325f60`) & static RAM | `1,216,128 B` / `262,144 B` | **`1,186,720 B` / `262,136 B`** | **`-29,408 B` / `-8 B`** | Within budget |

### 7.2 Wave 9 Verification & Challenger Audit

- **Host, Style, Miri, Xtensa & Invariants**: All host gates (`fmt`, `clippy -D warnings`, workspace tests, `cargo deny`, `verify-pure-rust --allow-phase1`, `smoltcp-seam` targeted + `medium-ip` feature check), strict `google_rust_audit.py --strict` (`0` errors / `0` warnings across all 5 leaf files), Miri (`0` UB / `0` leaks), Xtensa `clippy` + secret-free `--features provisioning-ap --release --locked` build (`1,186,720 B`), `cargo xtask build-bootloader` (`27,504 B`), and `cargo xtask verify-invariants` (`8/8 PASS`) passed.
- **Two Read-Only Challenger Audits**: Returned `0` HIGH, `4` MEDIUM (`ba_reorder` `flush_until` / empty-buffer `BAR` drain, `main.rs` `idle_no_work` short-circuit, `smoltcp_phy` `needs_wmm_drain` in-flight slot flags, `ccm.rs` partial-block keystream + stream bitplane zeroization), and `7` LOW items; all remediated and re-verified under the final gates and `GLB-046` benchmark run.

### 7.3 Wave 9 Live Silicon Hardware Benchmark Baseline (`2026-12-26 10:39 EST`, `172.22.1.55`)

- **Deployment & Live Conditions**:
  - Deployed commit `c325f60` (`app_sha256` `f1dba962dc9e7d1e04ce1a9cec159e479f61468ec48b0f36a549683fa060a5ed`) to `ota_0` (`0x20000`) over MAC-verified USB serial (`/dev/serial/by-id/usb-1a86_USB_Serial-if00-port0`, `d4:d4:da:5a:e7:3c`, passive serial restored `TIOCMGET=0x0000`, `DTR=0, RTS=0`, `HUPCL` off) after wireless OTA stopped on an absent local token (Invariant 66).
  - Target ran `role = balanced_hd`, `framesize = 1280x720`, mean JPEG size `39.8 KB` (`1.56x` Wave 5 `~25.5 KB` frames), `RSSI = -57 dBm`, and ambient RF noise `154.9–309.0` OFDM/s, `155.5–309.2` CCK/s, `284.5–344.1` RX aborts/s. (Wave 5 ran at `-65 dBm` and `502` OFDM/s; interpret cross-wave RF comparisons with this RF and payload difference in mind.)
  - An external LAN Port 81 viewer stayed active during Phase 0 (`55` frames sent) and Phase 5, and preempted `stream1` in the first `2x` Port 81 Phase 3 pass; a clean 15-second 3-socket rerun (`1x` Port 81 `/stream` + `1x` Port 80 `/snapshot` loop + `1x` Port 80 `/status` loop) gives the certified Phase 3 row below.

| Phase | Workload (`172.22.1.55`, `c325f60`) | Throughput & Latency | RF / MAC Efficiency & Stability |
|---|---|---|---|
| **Phase 0: Ping + Ambient** | `50` pings @ `10 Hz` (external Port 81 viewer active) | `50/50` (`0.0%` loss); `6.762` / `19.540` / `39.705 ms` (min/avg/max, `7.966 ms` mdev) | `87.62%` sub ACK (`1,557/1,777`), `90.76%` burst OK, `92.04%` RTS-BA, `78.75%` RTS-CTS, `0` HW BA miss, `0` RX rescues, `69.02 ms` max loop, `end MCS=7` |
| **Phase 1: Solo Stream** | `20.028 s` Port 81 `/stream` (`222` frames, `39,796.7 B` mean) | **`3.553 Mbps`** (`8.89 MB`, `11.08 FPS`, **`+12.1%`** vs. Wave 5 `3.170 Mbps`); gaps `p50 88.0`, `p95 103.4`, **`max 132.7 ms`**, **`0 > 150 ms`**, `0` errors | **`83.94%`** sub ACK (`6,256/7,453`), **`85.29%`** burst OK, **`90.01%`** RTS-BA, `71.62%` RTS-CTS, `0` HW BA miss, `0` RX rescues, `1` `ring_full`, `77` superseded, `69.02 ms` max loop, `end MCS=7` |
| **Phase 2: Loaded Concurrent** | `20.021 s` Port 81 `/stream` + `180` pings @ `10 Hz` + Port 80 `/status` & `/snapshot` | **`3.418 Mbps`** combined (`3.222` stream [`202` frames, `10.09 FPS`, `p50 93.3`, `p95 140.2`, `max 186.3 ms`, `5 > 150 ms`] + `0.196` HTTP; **`+12.8%`** vs. Wave 5 `3.031 Mbps`, **`+4.5%`** vs. Wave 4D `3.270 Mbps`); ping **`180/180` (`0.0%`)**, `6.495` / **`22.361`** / **`90.233 ms`**; HTTP **`24/24 OK`** (`12` `/status` `p50 56.4` / `max 98.5 ms` + `12` `/snapshot`) | **`86.15%`** sub ACK (`6,069/7,045`), **`87.44%`** burst OK, **`92.29%`** RTS-BA, `70.33%` RTS-CTS, `0` HW BA miss, `11` RX rescues, `6` `ring_full`, `73.44 ms` max loop, `end MCS=7` |
| **Phase 3: 3-Socket Saturation (Clean Rerun)** | `15.0 s`: `1x` Port 81 `/stream` + `1x` Port 80 `/snapshot` loop + `1x` Port 80 `/status` loop | **`2.988 Mbps`** aggregate (`1.655` stream [`81` frames, `5.39 FPS`, `gap_max 446.5 ms`] + `1.248` `/snapshot` + `0.085` `/status`); HTTP **`177/177 OK`** (`62/62` valid `/snapshot` + `115/115` `/status`, `0` fail) | **`88.89%`** sub ACK, **`88.97%`** burst OK, `0` HW BA miss, **`12` RX rescues** (**`-91.8%`** vs. Wave 5 `147`), `33` `ring_full`, **`81.86 ms`** max loop (**`-26.4%`** vs. Wave 5 `111.2 ms`), `end MCS=7` |
| **Phase 4: 25-Cycle Reconnect** | `25` cycles Port 81 connect -> first valid JPEG -> close | **`25/25 OK` (`100%`)**; **`p50 118.3 ms`**, **`p95 146.3 ms`**, **`max 156.6 ms`**, **`0 > 300 ms`**, **`0 > 800 ms`** | `88.06%` sub ACK (`892/1,013`), `88.49%` burst OK, `93.18%` RTS-BA, `0` HW BA miss, `0` RX rescues, `0` `ring_full`, `end MCS=7` |
| **Phase 5: `/status` Latency** | `50` sequential Port 80 `GET /status` (external viewer active) | **`50/50 OK` (`0` fail)**; `min 29.88 ms`, `p50 39.09 ms`, `p95 45.72 ms`, `max 46.63 ms` | Zero errors; `ampdu_ba_active = 1` |

- **Initial Preempted Phase 3 Note**: In the initial `2x` Port 81 pass (where the external Port 81 viewer preempted `stream1`), the remaining `1x` Port 81 + Port 80 pair achieved `3.328 Mbps` aggregate (`2.882` stream + `0.446` HTTP `58/58 OK`), `90.32%` sub ACK, `91.17%` burst OK, `94.73%` RTS-BA, `1` RX rescue, and `74.0 ms` max loop latency.
- **All-Phase Hardware Stability Counters**: `0` reboots (`rebooted_during_suite = false`), `0 B` DRAM/PSRAM drift (`free_dram = 81,920 B`, `free_psram = 1,283,272 B`), `wifi_rx_overflow = 0`, `wifi_rx_eth_drops = 0`, `wifi_rx_recycle_err = 0`, `tx_global_reset = 0`, `ampdu_fail_drain = 0`, `ampdu_fail_hw_err = 0`, `ampdu_fail_timeout = 0`, `ampdu_hw_ba_miss = 0`, `send_partial = 0`, `soi_miss = 0`, `overflow_aborts = 0`, `sccb_errors = 0`, `ampdu_ba_active = 1`, `burst_mcs_end = 7` across Phases 0–4 and the clean Phase 3 rerun (`final_status.burst_mcs = 5` at quiet post-Phase-5 read).

---

## 8. Wave 10 Wi-Fi Stack Immutable Performance Floor (`2026-12-26`, `33c5292`) & Complete Multi-Facet Verification Protocol

Wave 10 (`33c5292` on `master`, pushed to `origin/master`) updates `7` Rust files (`+1,125 / -425` lines) across `esp32-cam-wpa2` (`aes.rs`, `ccm.rs` — fixsliced row-byte AES-128/256, fused CCMP, and `sbox_2x_no_aff_cold` reuse in `Aes128Key::encrypt_block`) and `smoltcp-seam` (`iface/interface/ipv4.rs`, `iface/interface/mod.rs`, `socket/tcp.rs`, `socket/tcp/congestion.rs`, `wire/ip.rs` — checksum, IPv4 egress, congestion, and TCP in-order/SACK fast paths). `esp32-cam-wifi-mac`, `klipper-cam-fw`, `Cargo.toml`, `Cargo.lock`, `[profile.release]` (`lto = "fat"`), and `.claude/settings.json` stay untouched. The packaged image `fw_probe5_zeroshift.bin` (`app_sha256` `290de6ce216f`) runs live in `ota_0` on `172.22.1.55`, and **by explicit user mandate (`2026-12-26`) Wave 10 (`33c5292`) is locked as the new immutable performance floor** anchored in `docs/benchmarks/wifi_performance_floor_silicon.json` and `docs/benchmarks/wifi_performance_floor_host_glb046.json` (Project Invariant `P-2`).

### 8.1 Xtensa ESP32-WROVER Footprint & Hot-Symbol ELF Layout Baseline

| Metric (`elf_probe5_zeroshift` / `fw_probe5_zeroshift.bin`) | Locked Wave 9 (`c325f60`) | Wave 10 (`fw_probe5_zeroshift`) | Delta | Gate |
|---|---:|---:|---:|---|
| Packaged firmware `.bin` (`<= 1,769,472 B` / `0x1B0000`) | `1,186,720 B` (`67.07%`) | **`1,186,640 B`** (`67.06%`) | **`-80 B`** | `PASS` |
| Static DRAM (`.data` `11,432` + `.bss`/stack/uninit `250,704`) | `262,136 B` | **`262,136 B`** | **`0 B`** | `PASS` |
| IRAM (`.vectors` + `.rwtext*`) | `51,056 B` | **`51,056 B`** (`0xC770`) | `0 B` | `PASS` |
| Flash IROM `.text` (`@ 0x400d0020`) | `1,042,357 B` (est. `+128 B`) | **`1,042,229 B`** (`0xfe735`) | **`-128 B`** | `PASS` |
| Flash DROM (`.flash.appdesc` + `.rodata` `@ 0x3f400020`) | `81,812 B` | **`81,812 B`** | `0 B` | `PASS` |
| Live `free_dram` / `free_psram` (`172.22.1.55`) | `81,920 B` / `1,283,272 B` | **`81,920 B` / `1,283,272 B`** | `0 B` / `0 B` | `PASS` |
| `StaMacCore::handle_tx_done_action` (`13,945 B`) | `0x40155930` (`elf_bisect5`) | **`0x40155930`** | **`+0 B`** | `PASS` |
| `StaMacCore::poll_tick` (`7,908 B`) | `0x4015da28` (`elf_bisect5`) | **`0x4015da28`** | **`+0 B`** | `PASS` |

- **Binary hashes**: Full `.bin` SHA-256 `108b2c8e566c531a59494507f1050eac7b5555d476369bef1e46c5931693bce4`; live `app_sha256` (`ota_0` @ `0x20000`) `290de6ce216fc69120518e57973dbbce031ac896771cc740d072615163e3b2b9`.
- **Key crypto symbols**: `sbox_2x_no_aff_cold` @ `0x401cb2e8` (`520 B`), `Aes128Key2x::encrypt_rounds` @ `0x4019a0e8` (`3,066 B`).
- **Strike-3 Bimodal Layout Finding**: Earlier Wave 10 builds called `rk2.encrypt_rounds` from `Aes128Key::encrypt_block`, which grew the literal pool at `0x401554b4` by `+8 B`, shifted `StaMacCore::handle_tx_done_action` (`0x40155930 -> 0x40155938`) and `poll_tick` (`0x4015da28 -> 0x4015da30`), and triggered a `SPI0` `32 KB` cache-set bimodal `ampdu_partial_ba` jump (`7.4% -> 41.4%`, `3x–5.4x` burst-tail subframe drops on positions `3..7`). Switching `Aes128Key::encrypt_block` to `sbox_2x_no_aff_cold` pinned `StaMacCore` at `+0 B` and restored the `6.51%–11.11%` (`8.11%` cumulative) low-partial regime.

### 8.2 Host-Proxy `GLB-046` Best-of-5 Benchmark Baseline (`HOST_PROXY_CANDIDATE_ONLY`)

Host `x86_64` benchmarks (`5` `--release` passes against `894f40d`) recorded **`37` improved, `0` regressed across `83` host metrics** (exit code `0`). Per Project Invariant `P-1`, host `x86_64` results prove only host-side CPU speedup and never certify target-silicon non-degradation.

| Layer & Metric (`x86_64` Host Proxy) | Wave 9 Baseline (`894f40d`) | Wave 10 Candidate | Delta | Speedup |
|---|---:|---:|---:|---:|
| `esp32-cam-wpa2`: `ccmp_1514b_enc_raw_ns` | `34,866.64 ns` | **`20,312.00 ns`** | **`-41.74%`** | **`1.72x`** |
| `esp32-cam-wpa2`: `frame_bench_eth_to_80211_data_ccmp_1514B` | `35,226.00 ns` | **`20,616.00 ns`** | **`-41.48%`** | **`1.71x`** |
| `esp32-cam-wpa2`: `ccmp_1514b_dec_raw_ns` | `34,405.10 ns` | **`20,323.03 ns`** | **`-40.93%`** | **`1.69x`** |
| `esp32-cam-wpa2`: `rx_80211_sw_ccmp_1514b_ns` | `33,940.18 ns` | **`20,289.42 ns`** | **`-40.22%`** | **`1.67x`** |
| `esp32-cam-wpa2`: `ccmp_encrypt_frame_1514b_ns` | `35,009.55 ns` | **`21,371.37 ns`** | **`-38.96%`** | **`1.64x`** |
| `esp32-cam-wpa2`: `aes128_encrypt_block_ns` / `key_expand` | `346.28` / `334.80 ns` | **`234.88` / `244.26 ns`** | **`-32.2%` / `-27.0%`** | **`1.47x` / `1.37x`** |
| `smoltcp-seam`: `checksum_1460b_ns_per_seg` | `82.00 ns` | **`45.76 ns`** | **`-44.20%`** | **`1.79x`** |
| `smoltcp-seam`: `pseudo_hdr_v4_ns_per_call` | `3.56 ns` | **`2.35 ns`** | **`-34.14%`** | **`1.52x`** |
| `smoltcp-seam`: `iface_egress_ns_per_poll` | `6,492.00 ns` | **`4,442.00 ns`** | **`-31.58%`** | **`1.46x`** |
| `smoltcp-seam`: `tcp_inorder_ack_ns_per_ack` | `32.15 ns` | **`23.50 ns`** | **`-26.92%`** | **`1.37x`** |
| `smoltcp-seam`: `iface_single_burst_ns_per_burst` | `2,845.52 ns` | **`2,095.62 ns`** | **`-26.35%`** | **`1.36x`** |
| `smoltcp-seam`: `tcp_inorder_rx_1460b_ns_per_seg` | `62.89 ns` | **`47.61 ns`** | **`-24.29%`** | **`1.32x`** |
| `smoltcp-seam`: `tcp_sack_hole_scan_ns_per_call` | `11.55 ns` | **`9.14 ns`** | **`-20.85%`** | **`1.26x`** |

### 8.3 Wave 10 Live Silicon Hardware Measurements (`2026-12-26 16:01 EST`, `172.22.1.55`)

- **Deployment & RF Conditions**:
  - Flashed `fw_probe5_zeroshift.bin` (`app_sha256` `290de6ce216f`) to `ota_0` (`0x20000`) over physical USB serial (`/dev/serial/by-id/usb-1a86_USB_Serial-if00-port0`, MAC `d4:d4:da:5a:e7:3c`), then restored passive serial with `cargo xtask ensure-serial-passive --no-http-check` (`TIOCMGET=0x0000`, `DTR=0, RTS=0`, `HUPCL` off).
  - Target ran `role = balanced_hd`, `framesize = 1280x720`, Channel `6`, `RSSI = -61` to `-62 dBm` (`4–5 dB` weaker than Wave 9's `-57 dBm` run), mean JPEG size `29.2–29.4 KB` (`26.6%` smaller than Wave 9's `39.8 KB`), and ambient RF `101–124` OFDM/s, `101–124` CCK/s, `612–704` RX aborts/s.

| Phase | Workload (`172.22.1.55`, `fw_probe5_zeroshift`) | Throughput & Latency | RF / MAC Efficiency & Stability |
|---|---|---|---|
| **Phase 0: Idle Ping** | `50` pings @ `10 Hz` | `50/50` (`0.0%` loss); `6.155` / **`11.321`** / **`32.533 ms`** (min/avg/max, `6.037 ms` mdev) | `0` RX rescues, `0` HW errors, `110.99 ms` max loop, `end MCS=6` |
| **Phase 1: Solo Stream** | `20.023 s` Port 81 `/stream` (`299` frames, `29,226.9 B` mean) | **`3.511 Mbps`** (`8.79 MB`, `14.93 FPS`); gaps `p50 66.0`, `p95 83.0`, **`max 102.8 ms`**, `0 > 150 ms`, `0` errors | `76.21%` sub ACK (`6,220/8,162`), `77.65%` burst OK, `82.80%` RTS-BA, `74.79%` RTS-CTS, `0` HW BA miss, `0` RX rescues, `0` `ring_full`, `end MCS=7` |
| **Phase 2: Loaded Concurrent** | `20.027 s` Port 81 `/stream` + `180` pings @ `10 Hz` + Port 80 `/status` & `/snapshot` | **`3.367 Mbps`** combined (`3.224` stream [`275` frames, `13.73 FPS`, `p50 69.0`, `p95 106.1`, `max 130.0 ms`, `0 > 150 ms`] + `0.143` HTTP); ping `180/180` (`0.0%`), `5.912` / `22.776` / **`54.196 ms`**; HTTP `25/25 OK` (`13` `/status` `p50 69.6` / `max 98.9 ms` + `12` `/snapshot`) | `75.61%` sub ACK (`6,103/8,072`), `77.18%` burst OK, `81.07%` RTS-BA, `1` HW BA miss, **`0` RX rescues**, **`0` `ring_full`**, `end MCS=7` |
| **Phase 3: 3-Socket Saturation** | `15.009 s`: `1x` Port 81 `/stream` + `1x` Port 80 `/snapshot` + `1x` Port 80 `/status` | **`2.993 Mbps`** aggregate (`1.811` stream [`115` frames, `7.66 FPS`, `gap_max 198.2 ms`] + `1.118` `/snapshot` + `0.064` `/status`); HTTP `158/158 OK` (`72/72` `/snapshot` + `86/86` `/status`, `0` fail) | `73.91%` sub ACK (`4,545/6,149`), `73.91%` burst OK, `78.31%` RTS-BA, `0` HW BA miss, **`9` RX rescues**, **`2` `ring_full`**, `end MCS=7` |
| **Phase 4: 25-Cycle Reconnect** | `25` cycles Port 81 connect -> first valid JPEG -> close | **`25/25 OK` (`100%`)**; **`p50 94.3 ms`**, **`p95 107.2 ms`**, **`max 137.6 ms`**, `0 > 300 ms`, `0 > 800 ms` | `68.07%` sub ACK (`729/1,071`), `69.18%` burst OK, `79.35%` RTS-BA, `0` HW BA miss, `4` RX rescues, `0` `ring_full`, `end MCS=6` |
| **Phase 5: `/status` Latency** | `50` sequential Port 80 `GET /status` | `50/50 OK` (`0` fail); `min 30.79 ms`, `p50 39.95 ms`, `p95 65.38 ms`, `max 97.39 ms` | Zero errors; `ampdu_ba_active = 1` |

- **4-Pass Solo Stability (`ab_probe5_zeroshift.json`, `-61 dBm`, `27.6–28.9 KB` frames)**: `3.332 / 3.410 / 3.443 / 3.463 Mbps` (`14.89–15.00 FPS`), `partial_ba = 6.51% / 6.94% / 11.11% / 7.71%` (mean `8.07%`), `sub_ack = 74.48%–76.37%`, `burst_ok = 75.80%–78.21%`, `rts_ba = 82.10%–83.57%`, `0` `hw_ba_miss`.
- **Cumulative Status (`381.4 s`, `6,667` BlockAcks, `55,331` subframes)**: `partial_ba = 541 / 6,667` (`8.11%`), `sub_ack = 41,572 / 55,331` (`75.13%`), `0` reboots, `0 B` heap drift (`free_dram = 81,920 B`, `free_psram = 1,283,272 B`), and `0` across all `10` hardware error counters (`wifi_rx_overflow`, `wifi_rx_eth_drops`, `wifi_rx_recycle_err`, `tx_global_reset`, `ampdu_fail_drain`, `ampdu_fail_hw_err`, `ampdu_fail_timeout`, `send_partial`, `soi_miss`, `sccb_errors`).

### 8.4 Pareto Verdict & Trade-offs / Confounds (`IMP-2026-1226-001` / Project Invariant `P-1`)

Evaluating Wave 9 (`c325f60`) vs. Wave 10 (`fw_probe5_zeroshift`) with `~/.gemini/config/scripts/verify_pareto_claim.py --require-paired-aba` returns exit code **`4`**:

- **Verdict**: `CONFOUNDED_INCONCLUSIVE` / `MIXED_TRADEOFF` (`domain`: `target_runtime`, `zero_degradation_allowed`: `False`)
- **Confounds (Preventing `"Parity"` or `"Zero Regressions"` Claims)**:
  - **RF RSSI drift (`5.00 dB > 2.00 dB` limit)**: Wave 9 ran at `-57 dBm` vs. Wave 10 at `-62 dBm`.
  - **JPEG payload drift (`26.6% > 15.0%` limit)**: Wave 9 Phase 1 frames averaged `39.8 KB` (`60.5 KB` in the `-61 dBm` control) vs. Wave 10 `29.2 KB`.
  - **Unpaired suite (`paired_aba = false`)**: Phases 0–5 did not run back-to-back `A -> B -> A` on matched RF/scene conditions.
- **Individual Wave 10 Metrics Lower or Slower than Wave 9 (`c325f60`, `-57 dBm`)**:
  - Phase 1 solo goodput `-1.18%` (`3.553 -> 3.511 Mbps`), `sub_ack -7.73 pp` (`83.94% -> 76.21%`), `burst_ok -7.64 pp`, `rts_ba -7.21 pp`.
  - Phase 2 combined `-1.49%` (`3.418 -> 3.367 Mbps`), loaded ping avg `+1.88%` (`22.36 -> 22.78 ms`), `ampdu_hw_ba_miss` `0 -> 1`.
  - Phase 3 HTTP OK count `-10.7%` (`177 -> 158` requests in `15 s`).
  - Phase 4 `wifi_rx_rescues` `0 -> 4`, `sub_ack` `88.06% -> 68.07%`, `end MCS` `7 -> 6`.
  - Phase 5 `/status` `p50 +2.20%` (`39.09 -> 39.95 ms`), **`max +108.86%`** (`46.63 -> 97.39 ms`); `max_loop_latency_ms` `81.86 -> 110.99 ms`.
- **Individual Wave 10 Improvements (Within the Same Runs)**:
  - Flash `-80 B` (`1,186,640 B`), Phase 0 ping `-42.1%` avg / `-18.1%` max, Phase 1 `gap_max -22.5%` (`132.7 -> 102.8 ms`), Phase 2 ping max `-40.0%` (`90.23 -> 54.20 ms`) with `-100%` rescues and `ring_full`, Phase 3 rescues `-25.0%` (`12 -> 9`) and `ring_full` `33 -> 2`, and Phase 4 reconnect `-20.3%` p50 / `-26.7%` p95 / `-12.1%` max.
- **Immutable Performance Floor Lock-In (`2026-12-26`, User Mandate, Project Invariant `P-2`)**:
  - While the historical unpaired comparison between Wave 9 (`c325f60`, `-57 dBm`, `39.8 KB`) and Wave 10 (`33c5292`, `-62 dBm`, `29.2 KB`) remains honestly recorded as `CONFOUNDED_INCONCLUSIVE / MIXED_TRADEOFF`, the user explicitly locked **Wave 10 (`33c5292` / `fw_probe5_zeroshift.bin` / `app_sha256` `290de6ce216f`)** as the **new immutable performance floor** for all future work.
  - Machine-readable floor baselines live in `docs/benchmarks/wifi_performance_floor_silicon.json` (`target_runtime`, 5 Pareto dimensions across Phases 0–5) and `docs/benchmarks/wifi_performance_floor_host_glb046.json` (`host_proxy`, all 83 `GLB-046` host metrics).
  - **Non-Degradation & Immutability Contract**: No future change may degrade below this locked Wave 10 (`33c5292`) floor on any of the five Pareto dimensions. Future candidates must pass paired `A -> B -> A` six-phase silicon verification (`33c5292` as `A` vs. candidate as `B`) through `verify_pareto_claim.py --baseline docs/benchmarks/wifi_performance_floor_silicon.json --candidate <cand_hw.json> --require-paired-aba --assert-no-degradation` (`exit 0`, `PARETO_BETTER_VERIFIED`). Agents must never lower, relax tolerances on, or overwrite either floor JSON file without explicit user approval and a passing `PARETO_BETTER_VERIFIED` paired `A -> B -> A` run.

### 8.5 Complete Multi-Facet Verification Process (Mandatory Certification Runbook)

Every candidate optimization wave must pass all eight facets in order against the locked Wave 10 (`33c5292`) immutable floor before asserting `PARETO_BETTER_VERIFIED`:

| Facet | Scope & Purpose | Exact Commands / Mechanism | Hard Pass Criteria |
|---|---|---|---|
| **1. Host Correctness, Style & Policy** | Formatting, zero warnings, workspace + `smoltcp-seam` tests, license/advisory audit, pure-Rust & static invariants | `cargo fmt --all -- --check && cargo clippy --workspace --all-targets --target x86_64-unknown-linux-gnu --locked -- -D warnings && cargo test --workspace --target x86_64-unknown-linux-gnu --locked && cargo test --manifest-path crates/smoltcp-seam/Cargo.toml --no-default-features --features "proto-ipv4 medium-ip proto-ipv4-fragmentation socket-tcp" --target x86_64-unknown-linux-gnu && cargo deny check && cargo xtask verify-pure-rust --allow-phase1 && cargo xtask verify-invariants` + `google_rust_audit.py --strict` on edited Rust files | Exit code `0`, `0` warnings, `0` audit errors, `0` disallowed non-Rust files |
| **2. Memory Safety & UB (Miri)** | Pointer provenance, 4-byte DMA alignment (`#[repr(C, align(4))]`), volatile zeroization | `cargo +nightly miri test --target x86_64-unknown-linux-gnu -p esp32-cam-ll -p esp32-cam-conversions -p esp32-cam-types -p esp32-cam-bootloader -p esp32-cam-rf-clock -p esp32-cam-wpa2 -p esp32-cam-wifi-mac` + `smoltcp-seam` non-bench `--skip bench` | Exit code `0`, `0` UB, `0` leaks |
| **3. Xtensa Build, Size & ELF Layout** | Release cross-compile (`lto = "fat"` frozen per Invariant 68), bootloader `<= 0x7000`, image `<= 1,186,640 B`, DRAM `<= 262,136 B`, IRAM `<= 51,056 B`, hot-symbol layout check | `cargo +esp clippy --target xtensa-esp32-none-elf -Zbuild-std=core,alloc --workspace --features klipper-cam-fw/provisioning-ap --release --locked -- -D warnings && cargo +esp build --target xtensa-esp32-none-elf -Zbuild-std=core,alloc -p klipper-cam-fw --features provisioning-ap --release --locked && cargo xtask build-bootloader && espflash save-image --chip esp32 target/xtensa-esp32-none-elf/release/klipper-cam-fw fw.bin` + `readelf -SW` & `readelf -sW` diff vs. `33c5292` ELF | `0` warnings; `.bin <= 1,186,640 B`, `.data+.bss <= 262,136 B`, IRAM `<= 51,056 B`; flag any non-zero shift from `StaMacCore::handle_tx_done_action` (`0x40155930`) / `poll_tick` (`0x4015da28`) as `SPI0` `32 KB` cache-set risk |
| **4. Host-Proxy `GLB-046` Benchmarks** | 5-pass host `--release` microbenchmarks across all 83 metrics (`wpa2_baseline_perf`, `wifi_baseline_perf`, `wifi_pipeline_perf`, `smoltcp-seam` perf) | Run `--nocapture --test-threads=1` across all 4 suites (`5` passes) against `docs/benchmarks/wifi_performance_floor_host_glb046.json` using median/tail stats (never `min()` under `loadavg > 2.0`) | `0` regressed host metrics vs. `33c5292` floor; verdict strictly capped at **`HOST_PROXY_CANDIDATE_ONLY`** (never claim silicon non-degradation) |
| **5. Independent Challenger Audit** | Adversarial review of full diff for control-loop symmetry, key zeroization, `unsafe` invariants, and Power-of-Ten bounds | Dispatch disjoint read-only Challenger subagent on exact diff slices (`<= 8` files/items) | `0` unresolved HIGH/MEDIUM findings; re-run Facets 1–4 after fixes |
| **6. Physical USB Flash & Passive Serial** | Hardware safety (Invariants 66, 69, 70); explicit user approval required before touching hardware | Backup baseline `ota_0` on control-loop changes; verify USB port & MAC; `espflash write-bin --port /dev/serial/by-id/... --before default-reset --after hard-reset 0x20000 fw.bin && cargo xtask ensure-serial-passive --port /dev/serial/by-id/... --no-http-check` | Fresh `app_sha256` live on `ota_0`; `TIOCMGET=0x0000` (`DTR=0, RTS=0`, `HUPCL` off); cold `0V -> 5V` POR check if boot/PSRAM touched |
| **7. Paired `A -> B -> A` Six-Phase Silicon Suite** | Back-to-back locked `33c5292` (`A`) vs. candidate (`B`) vs. locked `33c5292` (`A`) across Idle Ping, Solo Stream, Loaded Concurrent, Clean 3-Socket Saturation, 25-Cycle Reconnect, and `50x` `/status` (plus optional `300 s` soak) | Run identical suite on `172.22.1.55` with no external Port 81 viewer; record `bssid`, `channel`, `wifi_rssi`, mean JPEG bytes, `p50/p95/max` gaps/pings/`/status`/reconnect, `ampdu_partial_ba`, `sub_ack`, `burst_ok`, `rts_ba`, `wifi_rx_rescues`, `ring_full`, `free_dram`, `free_psram`, and all 10 hardware error counters | Same AP BSSID & channel; `|ΔRSSI| <= 2 dB`; `|ΔJPEG_bytes| <= 15%`; `0` reboots; `0 B` heap drift; `0` HW error counters |
| **8. Pareto Verdict & Report Gate (`P-1` / `P-2`)** | Machine-enforced 5-dimension Pareto dominance against the locked floor and `PreToolUse` anti-premature-claim guard | `python3 ~/.gemini/config/scripts/verify_pareto_claim.py --baseline docs/benchmarks/wifi_performance_floor_silicon.json --candidate cand_hw.json --require-paired-aba --assert-no-degradation --markdown`; report writes guarded by `pre_tool_guard.py` (`DENY_GLB_007_UNVERIFIED_ZERO_DEGRADATION`) | Exit code `0` (`PARETO_BETTER_VERIFIED`) required; never claim `"strictly better"` or `"zero degradations"` on any other exit code; embed `## Pareto Verdict & Trade-offs / Confounds` |

---

## 9. Wave 11 Certified Live Silicon Baseline (`811220d`, `2026-12-27`)

Wave 11 (`811220d270ef9484915dcb465526bbe79342d568` / `fw_wave11_v81_fullstack_zero.bin`, full `.bin` SHA-256 `206d84a9b48f1ecc440cb65a87d3d8660e4b093c146d81cdcdab28812bf9e09b`, live `app_sha256` `dbaf5ef08f773dee102d9771c2c7f97334ad9f097abd6d3f29e35aeabe0747a6`) passed live 7-pair (`14`-leg) interleaved Channel 6 (`02:ec:da:b7:c8:b4`) silicon certification against Wave 10 (`33c5292`) as **`PARETO_BETTER_VERIFIED` (`exit 0`)** via unmodified `verify_pareto_claim.py --require-paired-aba --assert-no-degradation`.

### 9.1 Scope & SPI0 Cache-Line Layout Lock
- `crates/klipper-cam-fw/src/telemetry.rs` + `src/lib.rs`: 4-byte aligned `u32` word-wide volatile stack canary scan and `StackHwmCache` (`STACK_HWM_CACHE_MS = 1_000`, `0 B` `.bss`) with Miri tests (`9/9`, `0` UB).
- `crates/klipper-cam-fw/src/http.rs`: 2-digit unsigned `SliceWriter::write_dec_u32` fast path, `write_dec_u64` fast delegation for `v <= u32::MAX`, and `#[cold] #[inline(never)] fn write_dec_u64_large`.
- `crates/klipper-cam-fw/src/main.rs`: Cold-section placement (`.cold.text`) for boot breadcrumbs and `capture_live_hd_jpeg_with_diag`, `0 B` aligned delta on `capture_boot_dma_and_init_runtime`, untouched `run_provisioning_ap_loop`, single-shot TCP `FIN` piggyback (`close_p80_after_enqueue`) on non-snapshot Port 80 replies, and RFC 9293 active `FinWait1 | Closing | LastAck` drain.
- `crates/klipper-cam-fw/build.rs` + `tests/wp09_build_policy.rs`: `. = . + 52;` alignment, explicit GNU `ld` `EXCLUDE_FILE` placement for bundled `libphy` objects, and four unconditional SPI0 cache-line `ASSERT` guards (`bb_init` `0x401c09e4` `m32=4`, `register_chipv7_phy` `0x401c174c` `m32=12`, `ram_rfcal_pwrctrl` `0x401c3300` `m32=0`, `esp_hal_start_app_core` `0x401a33f4` `m32=20`). All `10` upstream networking/MAC/CCMP/esp-hal symbols (`0x400e1d90..0x401a33f4`) stayed at `+0 B` exact vs `33c5292` (`LmacHal::reload_rx_dma_ring`, `poll_net_burst`, `poll_net_device`, `StaMacCore::handle_tx_done_action` `0x40155930`, `StaMacCore::poll_tick` `0x4015da28`, `Aes128Key2x::encrypt_rounds` `0x4019a0e8`).

### 9.2 Gate 8A Paired 7x Silicon Certification (`A1..B7`, Ch 6, `-61.0 dBm`, `20` Improved / `41` Parity / `0` Regressed / `0` Confounds)

| Dimension | Metric | `Med(A)` (`33c5292`) | `Med(B)` (`811220d`) | Delta | Live `3.6 h` Soak (`18:39 EST`) |
|---|---|---:|---:|---:|---:|
| Throughput | `phase1_solo_goodput_mbps` | `3.237 Mbps` | **`3.351 Mbps`** | `+3.52%` | `3.450 Mbps` (`15.0 FPS`) |
| Throughput | `phase2_loaded_combined_mbps` | `3.321 Mbps` | **`3.361 Mbps`** | `+1.20%` | `3.432 Mbps` |
| Throughput | `phase3_sat_aggregate_mbps` | `2.923 Mbps` | **`3.041 Mbps`** | `+4.04%` | `3.104 Mbps` |
| Throughput | `phase3_sat_http_ok` | `160` | **`165`** | `+3.12%` | `163` |
| Latency | `phase5_status_p50_ms` / `p95` | `39.67` / `50.19 ms` | **`34.97` / `45.55 ms`** | `-11.85%` / `-9.24%` | `35.29` / `40.85 ms` (`max 48.58`) |
| Latency | `phase1_gap_max_ms` | `107.7 ms` | **`98.3 ms`** | `-8.73%` | `127.3 ms` (`p50 65.6`, `p95 82.1`) |
| Latency | `phase2_gap_max_ms` / `ping_max` | `133.7` / `67.05 ms` | **`127.0` / `57.07 ms`** | `-5.01%` / `-14.88%` | `128.1` / `68.58 ms` |
| Latency | `phase3_gap_max_ms` | `179.0 ms` | **`170.4 ms`** | `-4.80%` | `171.1 ms` |
| Latency | `max_loop_latency_ms` | `89.77 ms` | **`85.03 ms`** | `-5.28%` | `85.51 ms` |
| Reliability | `hw_errors_total` (worst leg) | `1` (`A4` timeout) | **`0`** (`0/7` legs) | `-100.0%` | `0` (`0/10` counters) |
| Reliability | `phase2_wifi_rx_rescues` / `phase3` | `2` / `39` | **`0` / `38`** | `-100%` / `-2.6%` | `0` / `13` (`ring_full = 0`) |
| Reliability | `cumulative_ampdu_partial_ba_pct` | `7.73%` | **`8.05%`** (`<= 8.11%`) | parity | `9.49%` |
| Footprint | `packaged_bin_bytes` | `1,186,640 B` | **`1,178,032 B`** | `-8,608 B` | `1,178,032 B` (`66.58%`) |
| Footprint | `flash_text` / `flash_drom` / `iram` | `1,042,229` / `81,812` / `51,056 B` | **`1,033,920` / `81,716` / `50,856 B`** | `-8,309` / `-96` / `-200 B` | `free_dram 81,920`, `free_psram 1,283,272` |

- **Monotone Floor Lock-In (`2026-12-27`, User Mandate)**: `docs/benchmarks/wifi_performance_floor_silicon.json` ratcheted `28` silicon thresholds tighter with `0` lowered numbers and `0` relaxed tolerances. `docs/benchmarks/wifi_performance_floor_host_glb046.json` ratcheted `packaged_bin_bytes` to `1,178,032 B` while keeping all `83` host thresholds intact (`46/46` deterministic host metrics matched with `0` diffs at `loadavg 0.88`; `4` of `5` benchmarked crates had zero code edits).

---

## 10. Next-Session Handoff Notes

1. **Locked Immutable Performance Floor (`811220d`, Project Invariant `P-2`)**: Wave 11 (`811220d`, `fw_wave11_v81_fullstack_zero.bin`, `app_sha256` `dbaf5ef08f77`, `1,178,032 B`) runs live on `172.22.1.55` `ota_0` and is locked as the immutable performance floor in `docs/benchmarks/wifi_performance_floor_silicon.json` and `docs/benchmarks/wifi_performance_floor_host_glb046.json`. Every future optimization candidate must measure paired `A -> B -> A` against `811220d` and pass `verify_pareto_claim.py --baseline docs/benchmarks/wifi_performance_floor_silicon.json --candidate <cand_hw.json> --require-paired-aba --assert-no-degradation` (`exit 0`, `PARETO_BETTER_VERIFIED`).
2. **Floor Immutability Rule**: Never edit, lower, or relax tolerances in `docs/benchmarks/wifi_performance_floor_silicon.json` or `docs/benchmarks/wifi_performance_floor_host_glb046.json` without explicit user approval and a verified `PARETO_BETTER_VERIFIED` paired `A -> B -> A` run.
3. **CI Watch & Sibling Parity**: Verify GitHub `Rust CI` and `Pre-Commit` after pushing `master`, and keep `esp32-wifi-mac-rs` (`7a4739e` on `main`) synced when Wi-Fi MAC/WPA2 crates change.
4. **Planned Rebrand Sprint & Local Unstaged File**: Keep `.claude/settings.json` unstaged untouched until needed.
