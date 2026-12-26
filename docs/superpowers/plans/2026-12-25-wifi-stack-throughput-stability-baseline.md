# Wi-Fi Stack Throughput and Stability Baseline (`2026-12-25`)

> **Status**: New certified Wi-Fi stack baseline on `master` (building directly on `a8bd961`).
> **Hardware Target**: `ESP32-WROVER-DEV` (`172.22.1.55`, MAC `d4:d4:da:5a:e7:3c`, USB `/dev/serial/by-id/usb-1a86_USB_Serial-if00-port0`, passive serial `TIOCMGET=0x0000`, `DTR=0, RTS=0`, `HUPCL` off).
> **Live Firmware Binary**: `app_sha256` `01475efe0f9b37472439cfed9d9ff0307211228d1d54462e471f7aeee04b4fc9` (`--features provisioning-ap`, `ota_0` @ `0x20000`), image size `1,194,496 / 1,769,472 B` (`67.51%`), `free_dram = 81,920 B`, `free_psram = 1,283,064 B` (`+36.8 KiB` net free PSRAM vs. `a8bd961`).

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

## 5. Next-Session Handoff Notes

1. **Sibling Parity (`esp32-wifi-mac-rs`)**: Backport the 5 `crates/esp32-cam-wifi-mac/src/{controller,irq,smoltcp_phy,sta_fsm,tx_adapt}.rs` commits to sibling repository `esp32-wifi-mac-rs` when syncing siblings.
2. **Large-Payload (`~59 KB`) SPSC Drain Scaling**: Tune `drain_core1_spsc_to_triple` in `crates/klipper-cam-fw/src/main.rs` so payloads above `32 KB` drain without `ring_full` drops while preserving `0` RX DMA rescues under saturation.
3. **CI Watch**: Verify GitHub `Rust CI` and `Pre-Commit` pass on the new baseline commit on `master`.
