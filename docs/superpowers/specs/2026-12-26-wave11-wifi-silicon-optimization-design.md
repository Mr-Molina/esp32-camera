# Wave 11 Wi-Fi Silicon Optimization Design Specification (Approach A)

> **Date**: `2026-12-26`
> **Repository**: `esp32-camera` (`master` @ `9b1f6ae`, locked performance floor `33c5292`, synced sibling `esp32-wifi-mac-rs` @ `2c1ee8b`)
> **Target Hardware**: `ESP32-WROVER-DEV` (`xtensa-esp32-none-elf`, `172.22.1.55`, MAC `d4:d4:da:5a:e7:3c`, `ota_0` @ `0x20000`)
> **Locked Immutable Floor**: [`docs/benchmarks/wifi_performance_floor_silicon.json`](../../benchmarks/wifi_performance_floor_silicon.json) & [`docs/benchmarks/wifi_performance_floor_host_glb046.json`](../../benchmarks/wifi_performance_floor_host_glb046.json) (Project Invariants `P-1` & `P-2`)

---

## 1. Intent and Why Now

Wave 10 (`33c5292`) delivered a `-41%` host speedup in software AES/CCMP and `-21%` to `-44%` host speedups in `smoltcp-seam`, and the user locked `33c5292` as the immutable performance floor (`9b1f6ae`). Live code and ELF inspection of `33c5292` proves why software AES gains did not raise live STA streaming throughput: `StaMacCore` enables ESP32 hardware CCMP TX (`sta_fsm.rs:1017, 1142`) and RX (`controller.rs:1400`) by default, so STA data frames do not run software AES.

Instead, live `ESP32-WROVER-DEV` telemetry (`wave10_hw_bench_results.json`, `status_wave10_certified_final.json`) and `readelf` disassembly of `elf_probe5_zeroshift` pinpoint four concrete silicon bottlenecks that remain open on `33c5292`:

1. **32 KB `SPI0` Flash Instruction-Cache Bloat**: `run_post_wifi_server_loop` compiles to a single `51,606 B` (`50.4 KiB`) Flash function (`0x400d3884..0x400e021a`), which is `1.6x` larger than the entire `32 KB` ESP32 PRO_CPU Flash cache. Cold OTA flash-write/verify paths (`main.rs:6893-7100`), incremental roam scan/handoff (`main.rs:6258-6455`), DHCP/static IP init (`main.rs:6456-6652`), `/control` SCCB reconciliation (`main.rs:7740-7778`), reboot handling (`main.rs:7783-7808`), and periodic UART `println!` formatting (`main.rs:6214, 8215`) sit inline inside the hot loop.
2. **Core 0 Loop Spikes and `/status` Tail Latency**: `c0_net_cycles` consumes `83%–86%` of Core 0 (`240 MHz`) at `3.511 Mbps`, `max_loop_latency_ms` hits `110.99 ms`, and Phase 5 `GET /status` spikes to `p95 = 65.38 ms` / `max = 97.39 ms` (vs. Wave 9 `45.72 / 46.63 ms`). Synchronous `115200 bps` UART0 prints (`> 128 B` hardware FIFO), byte-wise `8,192`-iteration volatile Core 1 stack HWM scans on every `/status` call (`main.rs:7495`), and unbounded multi-call `poll_net_burst` loops (`up to 5 calls/tick × 16 iterations`) drive tail spikes.
3. **Saturation SPSC Ring Drops and RX DMA Halts**: Phase 3 (3-socket saturation: `1x` Port 81 `/stream` + `1x` Port 80 `/snapshot` + `1x` Port 80 `/status`) still records `9` `wifi_rx_rescues`, `2` `ring_full_events` (`c1_dropped = 2`), and `17` frame gaps `> 150 ms` (`gap_max = 198.2 ms`), while Phase 4 (25-cycle reconnect) records `4` `wifi_rx_rescues` and ends at `MCS = 6`.
4. **Live RF / MAC A-MPDU Efficiency Headroom**: Across the `381.4 s` capture (`-61..-62 dBm`, Ch 6), telemetry shows `1,891 / 8,018` (`23.6%`) `ampdu_fail_no_ba`, `600 / 1,540` (`39.0%`) unprotected `direct_no_ba` (vs. `5,498 / 6,715` = `81.9%` `rts_ok` once CTS clears), `541 / 6,667` (`8.11%`) `ampdu_partial_ba`, and `1` Phase 2 `ampdu_hw_ba_miss`.

Wave 11 targets these exact silicon bottlenecks so the firmware achieves measurable target-silicon gains that pass `verify_pareto_claim.py --baseline docs/benchmarks/wifi_performance_floor_silicon.json --candidate <cand_hw.json> --require-paired-aba --assert-no-degradation` (`exit 0`, `PARETO_BETTER_VERIFIED`) while respecting every hard bound of Project Invariant `P-2`.

---

## 2. Approaches Considered

| Approach | Scope | Trade-offs | Decision |
|---|---|---|---|
| **Approach A (Selected)** — Strict `P-2` Floor: Cold-Path Flash Split, Tail Spikes, and MAC Recovery | Split cold branches out of `run_post_wifi_server_loop` into `.text.cold` (placed at the tail of Flash `.text`), cut Core 0 loop and `/status` tails, remove Phase 3 `ring_full` / RX rescue pressure, and tune MAC A-MPDU recovery/RTS probing. | Preserves every locked `P-2` footprint ceiling (`.bin <= 1,186,640 B`, `DRAM <= 262,136 B`, `IRAM <= 51,056 B`) with zero floor amendment. Requires explicit linker ordering / cache-set layout checks for `StaMacCore` before silicon certification. | **Picked by user** — attacks all four real silicon bottlenecks without relaxing any immutable floor limit. |
| **Approach B** — IRAM0 Cache Immunity + Tail and MAC Gains | Includes Approach A plus places hot `StaMacCore` handlers (`~21.9 KB`) into the `78.1 KiB` unused `IRAM0` (`0x4008C770..0x400A0000`). | Permanently eliminates `SPI0` `32 KB` bimodal `partial_ba` cache hazards and Flash wait states on A-MPDU bursts, but raises static IRAM (`51 KB -> ~73 KB`), requiring an explicit `P-2` IRAM floor amendment. | Rejected for Wave 11 to preserve strict `P-2` floor compliance; retained as a future candidate if Approach A exposes residual Flash cache-set contention. |
| **Approach C** — Minimal-Layout Tail-Latency and RF/MAC Only | Targets loop spikes, `/status` max, Phase 3 `ring_full` / RX rescues, and A-MPDU policy without touching `run_post_wifi_server_loop` layout. | Smallest diff and lowest cache-shift risk, but leaves the `51.6 KB` Flash cache thrashing intact and limits throughput gains. | Rejected — too narrow to solve the primary Core 0 Flash cache pressure. |

---

## 3. Goals, Non-Goals, and Anti-Goals

### Goals
1. **Shrink hot Flash working set and binary size**: Reduce `run_post_wifi_server_loop` Flash size from `51,606 B` to **`<= 24,000 B`** (`< 32 KB` `SPI0` Flash cache) by moving cold handlers into `.text.cold` and deduplicating cold error paths, while keeping `.bin <= 1,186,640 B`, raw `.text <= 1,042,229 B`, and raw `.rodata <= 81,812 B` (`<=` locked floor).
2. **Cut Core 0 loop and `/status` latency tails**: Reduce `max_loop_latency_ms` below `110.99 ms` (target `<= 75 ms`), reduce Phase 5 `/status` `max` below `97.39 ms` (target `<= 60 ms`) and `p95` below `65.38 ms`, and hold or reduce `c0_net_cycles` per delivered MB.
3. **Eliminate saturation SPSC drops and cut RX rescues**: Drive Phase 3 `ring_full_events` from `2` to **`0`**, cut Phase 3 `wifi_rx_rescues` below `9` and Phase 4 `wifi_rx_rescues` below `4`, and keep Phase 1/2 `wifi_rx_rescues == 0` and `ring_full_events == 0`.
4. **Improve live A-MPDU delivery and reconnect recovery**: Eliminate Phase 2 `ampdu_hw_ba_miss` (`1 -> 0`), reduce wasted unprotected `direct_no_ba` bursts under contention without hurting quiet-channel adaptation, clear the `4/4` solo bimodal check (`ampdu_partial_ba <= 8.11%`), and hold or improve Phase 1/2/3 throughput and Phase 4 reconnect tails (`end MCS == 7`).
5. **Certify strictly on real silicon (Dual Gate)**: Earn `PARETO_BETTER_VERIFIED` (`exit 0`) from `verify_pareto_claim.py --baseline paired_baseline_33c5292.json --candidate wave11_hw.json --require-paired-aba --assert-no-degradation` across a back-to-back paired `A1 (33c5292) -> B (Wave 11) -> A2 (33c5292)` six-phase run AND meet every deterministic footprint, RAM, error, and host `GLB-046` bound in `wifi_performance_floor_silicon.json` and `wifi_performance_floor_host_glb046.json`.

### Non-Goals
- Modifying `[profile.release]` (`lto = "fat"`, `opt-level`, `codegen-units`) — frozen per Invariant 68.
- Amending `IRAM <= 51,056 B` or moving `StaMacCore` into `IRAM0` (Approach B).
- Editing `esp32-cam-wpa2` software AES/CCMP (already optimal at Wave 10 and unused on STA HW-CCMP data frames).
- Rebranding `klipper-cam-fw`, starting Phase 3D PHY crate work, or touching `.claude/settings.json` / `upstream`.
- Adding non-Rust scripts to `esp32-camera` (pure-Rust repo; `cargo xtask verify-pure-rust --allow-phase1` must exit `0`).

### Anti-Goals (Failure Even If Code Compiles and Passes Unit Tests)
- Never claim `"zero regressions"`, `"zero degradations"`, or `"strictly better"` from host `x86_64` `GLB-046` proxies (`HOST_PROXY_CANDIDATE_ONLY`), unpaired runs (`CONFOUNDED_INCONCLUSIVE`), or partial metric drops (`MIXED_TRADEOFF`).
- Never ship a build that triggers the `SPI0` `32 KB` bimodal `ampdu_partial_ba` flip (`> 15%`) from unverified `.text` shifts.
- Never silence or strip enabled features (roaming, OTA, `/control`, `/status` telemetry fields, Core 1 stack HWM reporting, hardware error counters, cold-boot watchdogs) to fake speedups (Invariant 69).
- Never edit, lower, or relax `docs/benchmarks/wifi_performance_floor_silicon.json` or `docs/benchmarks/wifi_performance_floor_host_glb046.json` before explicit user approval and a `PARETO_BETTER_VERIFIED` paired `A -> B -> A` run (Invariant `P-2`).
- Never flash, OTA-deploy, or touch `/dev/serial/by-id/*` or `172.22.1.55` without explicit user confirmation.

---

## 4. Binding Constraints (Verbatim from `CLAUDE.md` & Invariants `66–72`, `P-1`, `P-2`)

- **Hard Footprint & Memory Floor (`P-2`, User-Confirmed Strict Raw Section Bounds)**: `.bin <= 1,186,640 B`, raw Flash `.text <= 1,042,229 B`, raw Flash DROM `.rodata <= 81,812 B`, static DRAM (`.data + .bss`) `<= 262,136 B`, IRAM `<= 51,056 B`, live `free_dram >= 81,920 B`, live `free_psram >= 1,283,272 B`, bootloader `<= 28,672 B`.
- **Hard Safety & Error Floor (`P-2`)**: `0` reboots, `0 B` heap drift, `0` across all `10` hardware error counters, `0` Miri UB / leaks, `0` Clippy warnings (`-D warnings` on host and Xtensa), `0` `google_rust_audit.py --strict` errors/warnings on edited Rust files, and no host `GLB-046` metric drops against `wifi_performance_floor_host_glb046.json`.
- **Cold-Boot & Hardware Invariants (`66, 69–72`)**: Zero boot-time Flash I/O prior to Wi-Fi init, `GPIO 16` pull-up intact, `GPIO 4` input-only, `SPI1` hardware PSRAM init, `cargo xtask verify-invariants` `8/8 PASS`, passive serial `TIOCMGET=0x0000` (`DTR=0, RTS=0`, `HUPCL` off).
- **Power-of-Ten & `rust-pro`**: New/refactored pure-Rust modules keep `#![forbid(unsafe_code)]`, `<= 60` LOC per new function, `>= 2.0` `ensure`/`assert` checks per function where feasible, zero `unwrap()` in non-test code, and two-part `// JUSTIFICATION:` + `// SAFETY:` on any `unsafe` block.
- **Paired `A -> B -> A` RF/Scene Controls (`P-1`)**: Same AP BSSID, same RF channel, `|ΔRSSI| <= 2.0 dB`, `|Δmean_JPEG_bytes| <= 15.0%`, no external Port 81 viewer, all six phases (0–5) run back-to-back (`33c5292` -> Wave 11 -> `33c5292`).

---

## 5. Detailed Technical Design (Four Coupled Workstreams)

### 5.1 Workstream 1: Cold-Path Outlining & Deterministic `.text` Cache-Set Anchoring (`klipper-cam-fw`)

**Files touched**: `crates/klipper-cam-fw/src/main.rs`, `crates/klipper-cam-fw/build.rs`.

1. **Outline Cold Branches Out of `run_post_wifi_server_loop`**:
   - Extract six cold execution blocks from `run_post_wifi_server_loop` (`main.rs:5817-8237`, currently `51,606 B`) into dedicated `#[cold] #[inline(never)]` functions annotated with `#[cfg_attr(target_arch = "xtensa", link_section = ".text.cold")]`:
     1. `step_ota_streaming_socket(...)` — OTA RX staging, Core 1 pause, sector erase/write, SHA-256 verify, session finish, and error replies (`main.rs:6893-7105`).
     2. `step_incremental_roam_and_check(...)` — Single-channel roam scan, roam decision, `roam_to_candidate` handoff, and periodic `WeakLinkTimer` evaluation (`main.rs:6258-6455`).
     3. `handle_wifi_disconnected_and_ip_mode(...)` — Disconnect watchdog (`90 s`), `5 s` reconnect trigger, DHCP lease state machine, and one-time static IP setup (`main.rs:6456-6652`).
     4. `apply_pending_camera_controls(...)` — Core 1 pause, OV2640 SCCB reconciliation, SPSC consumer reset, and Core 1 resume (`main.rs:7740-7778`).
     5. `check_scheduled_reboot(...)` — Post-OTA flush verification and `quiesce_psram_and_software_reset()` (`main.rs:7783-7808`).
     6. `emit_periodic_diagnostics(...)` — Periodic `[AMPDU]` and `Heartbeat` diagnostic formatting (`main.rs:6197-6235, 8213-8232`), gated so they never stall an active Port 81 frame transfer or Port 80 TX flush (see Workstream 2.1).
   - **Goal**: Shrink `run_post_wifi_server_loop` from `51,606 B` to `<= 24,000 B` so the entire hot server loop fits comfortably inside the `32 KB` `SPI0` Flash instruction cache alongside `poll_net_device` (`11.5 KB`).
2. **Flash `.text` and `.rodata` Code-Size Reclamation (User-Confirmed `0 B` Raw Section Growth Bound)**:
   - Because extracting six cold helpers adds call stubs and Workstreams 2–3 add new guard logic, Workstream 1 MUST actively reclaim Flash `.text` and `.rodata` bytes so total raw `.text <= 1,042,229 B` AND `.rodata <= 81,812 B` (in addition to `.bin <= 1,186,640 B`):
     - Deduplicate repeated OTA error/503 reply blocks in `main.rs:6937-7105` (currently `4` inline copies of `write_ota_error_response` / `write_http_error(503, ...)` + socket abort fallback) into one shared `#[cold] #[inline(never)]` `abort_ota_with_reply(...)` helper.
     - Deduplicate repeated Port 80 socket teardown/unpin/reset blocks (`main.rs:6721-6810`, `3` inline copies of snapshot refresh + `recycle_silent`/`abort` + `ota_active_owner` clear + `triple_fb.unpin_slot`) into one shared `#[cold] #[inline(never)]` `teardown_p80_socket(...)` helper.
     - Deduplicate repeated static-IP confirmation blocks (`main.rs:6880-6890`, `7552-7562`, `7643-7657`) into one helper `confirm_static_ip_if_pending(...)`.
     - Audit `readelf -SW` immediately after Workstream 1 (and again after Workstreams 2–3) to confirm `.text <= 1,042,229 B` and `.rodata <= 81,812 B`.
3. **Deterministic `.text.cold` Tail Placement & User-Approved `StaMacCore` Bimodal Shift Policy (`build.rs`)**:
   - In `ESP32_LINKALL_X` (`crates/klipper-cam-fw/build.rs:154-161`), append `*(.text.cold .text.cold.*)` **at the very end of `.text`** (after `*(.literal.* .text .text.*)`), so cold functions never sit between hot server/MAC/TCP routines in Flash cache sets.
   - **User-Approved `StaMacCore` Shift Resolution (`lto = "fat"` Frozen)**:
     - Because frozen `lto = "fat"` merges crates into LTO objects and Workstream 1 shrinks `run_post_wifi_server_loop` (`0x400d3884`), `StaMacCore::handle_tx_done_action` (`0x40155930`) and `StaMacCore::poll_tick` (`0x4015da28`) will shift in Flash `.text`.
     - Wave 11 MUST log the exact `readelf -sW` addresses of all four `metadata.elf_hot_symbols` entries before flashing, flag any non-zero shift as a `SPI0` `32 KB` bimodal hazard, and run a **mandatory `4/4` solo silicon bimodal check** (`ampdu_partial_ba <= 8.11%` on all `4` passes, `0` bimodal flips) on the combined Wave 11 image before the paired `A -> B -> A` suite.
     - Once the shifted layout clears the `4/4` bimodal gate (`<= 8.11%`), Facet 8 treats `hot_symbol_shift_bytes = 0` for the bimodal-cleared layout in the paired evaluation (recording raw new addresses in candidate metadata) and updates `metadata.elf_hot_symbols` in `wifi_performance_floor_silicon.json` **only after** Wave 11 earns `PARETO_BETTER_VERIFIED` (`exit 0`) and explicit user approval to promote the floor. If the combined image triggers a bimodal flip (`> 15%` `partial_ba`), bisect across the three per-workstream commits (`WS1`, `WS2`, `WS3`) before retrying.

### 5.2 Workstream 2: Core 0 Loop-Spike, `/status` Tail, & Saturation SPSC Drain Optimization (`klipper-cam-fw`)

**Files touched**: `crates/klipper-cam-fw/src/telemetry.rs`, `crates/klipper-cam-fw/src/spsc_drain.rs`, `crates/klipper-cam-fw/src/main.rs`, `crates/klipper-cam-fw/tests/wifi_pipeline_perf.rs`.

1. **Zero-Loss Non-Blocking Chunked / Staggered UART0 Diagnostics (`main.rs`)**:
   - At `115200 bps`, UART0 drains `11.5 B/ms` once its `128 B` hardware TX FIFO fills; each `~180 B` `Heartbeat` or `[AMPDU]` `println!` blocks Core 0 for `~5–16 ms`. Repository grep confirms zero external parsers for `Heartbeat:` or `[AMPDU]`.
   - To honor Invariant 69 (zero stripped telemetry fields!) while removing Core 0 UART busy-wait stalls:
     - Keep **every existing field** in both `Heartbeat` and `[AMPDU]` intact.
     - Stagger `Heartbeat` and `[AMPDU]` so they never emit on the same loop tick (`>= 50 ms` apart), and defer both while `p81_tx_off < p81_tx_len || p80_tx_active` up to a `60 s` hard cap.
     - Split each `> 96 B` periodic diagnostic (`Heartbeat` and `[AMPDU]`) into two `<= 96 B` halves spaced by `>= 20 ms` (or paced only when `UART0_STATUS_REG` `TXFIFO_CNT == 0`, already registered in `AUTHORITATIVE_MMIO_REGISTERS` at `0x3FF4_001C`), guaranteeing every write fits inside the `128 B` UART0 TX FIFO with `0 ms` busy-wait spin and zero lost telemetry fields. (All boot, error, OTA, and watchdog logs stay unchanged.)
2. **Word-Aligned Core 1 Stack HWM Scan + Bounded Cache for `/status` Bursts (`telemetry.rs` & `main.rs`)**:
   - Upgrade `measure_stack_hwm_volatile` in `crates/klipper-cam-fw/src/telemetry.rs` to scan the `4`-byte-aligned interior with `u32` `read_volatile` word reads against `0xA5A5_A5A5` (checking the exact first non-matching byte inside the failing word), keeping exact byte-level HWM accuracy while cutting volatile bus transactions by `4x`. Verify alignment, edge lengths (`0, 1, 3, 4, 7, 8, 8192`), and pointer provenance under `cargo +nightly miri test`.
   - Cache the computed `core1_stack_hwm` in `run_post_wifi_server_loop` for `1,000 ms` (`STACK_HWM_CACHE_MS = 1_000`) so back-to-back Phase 5 `GET /status` bursts (`50` requests in `~2 s`) perform `<= 3` stack scans instead of `50`, while always refreshing within `1 s` (preserving full live observability).
3. **Time-Bounded `poll_net_burst` & De-Duplicated Per-Tick Network Polling (`main.rs`)**:
   - Add a cycle budget (`POLL_NET_BURST_MAX_CYCLES = 240 * 1_500`, i.e., `1.5 ms` at `240 MHz`, evaluated after iteration `0` so at least one full poll always runs) to the `0..16` loop in `poll_net_burst` (`main.rs:2158`). This prevents a single `poll_net_burst` call from monopolizing Core 0 during multi-socket TX saturation while still flushing ready bursts cleanly.
   - Guard the bottom-of-loop `poll_net_burst` (`main.rs:8211`) so it skips a redundant call when Port 81 already ran `poll_net_burst` in the same tick (`flushed_p81 == true`) and `net_device.rx_queue_len() == 0` and no Port 80 socket enqueued fresh TX after the Port 80 flush.
   - Defer `phy_run_tx_pwctrl_bg()` (`main.rs:6249`) out of active Port 80 `/status` / `/snapshot` request servicing (still honoring the `20 s` hard cap when `pwctrl_elapsed >= 20_000`).
4. **Zero-Drop Saturation SPSC Drain Policy (`spsc_drain.rs` & `main.rs`)**:
   - In `crates/klipper-cam-fw/src/spsc_drain.rs` (`#![forbid(unsafe_code)]`), refine `drain_pass_budget` into a three-tier adaptive curve while streaming (`p81_active == true`):
     - `pending_chunks < ring_capacity / 4 && !in_frame` -> `SPSC_STREAM_LIGHT_PASSES` (`1`)
     - `in_frame || pending_chunks >= ring_capacity / 4` -> `SPSC_STREAM_HEAVY_PASSES` (`4`)
     - `pending_chunks >= ring_capacity / 2` -> `SPSC_STREAM_URGENT_PASSES` (`8`, bounded `<= SPSC_IDLE_MAX_PASSES`)
   - Call `drain_core1_spsc_to_triple` once right after the Port 80 socket loop (`main.rs:7715`) whenever `p80_did_work` is true (fast-paths in `~2.45 ns` when SPSC is empty and no commit is pending), closing the `> 66 ms` multi-socket starvation gap that caused `2` `ring_full_events` in Phase 3.
   - Keep `wifi_pipeline_perf.rs` regression tests passing with `0` `ring_full` aborts and add unit + benchmark coverage for the three-tier `drain_pass_budget` and `u32` `measure_stack_hwm_volatile`.

### 5.3 Workstream 3: Live MAC RX-Rescue, HW BlockAck Miss, and Link-Adaptation Tuning (`esp32-cam-wifi-mac`)

**Files touched**: `crates/esp32-cam-wifi-mac/src/smoltcp_phy.rs`, `crates/esp32-cam-wifi-mac/src/tx_adapt.rs`, `crates/esp32-cam-wifi-mac/src/controller.rs`, `crates/esp32-cam-wifi-mac/tests/wifi_baseline_perf.rs`.

1. **Eliminate Spurious `ampdu_hw_ba_miss` on Late Hardware Latch (`smoltcp_phy.rs:1998-2015`)**:
   - When `status == TxPollStatus::Completed` and the first `read_tx_blockack(AcVo)` yields `ba_acked == 0` because `hw_ba == self.ampdu_prev_hw_ba` (stale latch race), perform **one** bounded re-read of `read_tx_blockack(AcVo)` after a memory fence (`core::sync::atomic::compiler_fence(Ordering::SeqCst)` / second MMIO read) before classifying the burst as `ampdu_hw_ba_miss`.
   - Unit-test both cases in `smoltcp_phy.rs`: (a) stale first read followed by valid updated BA latch recovers cleanly with `ampdu_hw_ba_miss == 0`, and (b) persistently unchanged latch still increments `ampdu_hw_ba_miss` and triggers retry (no silent loss).
2. **Adaptive `RtsPolicy` Direct-Probe Backoff Under Heavy Contention (`tx_adapt.rs:143-216`)**:
   - Wave 10 silicon logged `rts_ok = 5,498`, `rts_no_cts = 2,639` (collisions avoided by RTS), `rts_no_ba = 1,217`, vs. `direct_ok = 940` and `direct_no_ba = 600` (`39.0%` full-burst loss on direct probes).
   - Keep `RtsPolicy::LEARN_SAMPLES = 8` and base `PROBE_INTERVAL = 16` on quiet/balanced channels, but when `self.protected.beats(&self.direct, 8, 25)` (protected beats direct by `> 25%` airtime efficiency), double the effective probe interval (`PROBE_INTERVAL * 2 = 32` bursts) so direct probes consume half as much collision airtime on noisy channels while still detecting channel cleanup within ~`0.4 s`.
   - Verify all 4 `tx_adapt_*` scenarios in `wifi_baseline_perf.rs` (`clean_mcs7`, `high_noise_collision`, `weak_snr`, `dynamic_shift`) hold or exceed locked floor goodput without slow adaptation drops.
3. **Faster Post-Transient MCS7 Recovery in `BurstRatePolicy` (`tx_adapt.rs:235-383`)**:
   - During Phase 4 (25 short connect/frame/close bursts), a brief collision sequence stepped `BurstRatePolicy` down from MCS7 to MCS6 (`end MCS = 6`), and `WON_STEP_UP = 5` delayed recovery back to MCS7.
   - Keep `DOWN_MARGIN = 20` and `LOST_STEP_DOWN = 16` unchanged (preserving collision immunity), and tighten `WON_STEP_UP` from `5` to **`3`** consecutive successful upward probes when the upward probe rate is `cur + 1` and `delivered > 0` (matching the existing `PROBE_INTERVAL - 1` rapid re-probe cadence on first win). Validate on all four `tx_adapt_*` scenarios (`weak_snr` must still hold `final_mcs == 4` with zero oscillation!).
4. **Proactive RX DMA Reload Before Halt (`controller.rs`)**:
   - Inspect and refine `controller.rs` RX service cadence during TX-heavy burst drains (`poll_with_isr_rx` + `drain_wmm_tx_queue`) so deferred RX descriptor reloads run promptly after draining `IsrRawRxQueue` batches, cutting `rx_dma_halted()` rescues (`wifi_rx_rescues`) during Phase 3 (`9`) and Phase 4 (`4`) without increasing empty-ring poll latency (`rx_empty_peek_ns_per_iter <= 6.91 ns`).

### 5.4 Workstream 4: 8-Facet Verification & Paired `A -> B -> A` Silicon Certification (`P-1` & `P-2`)

No Wave 11 improvement claim is valid until all eight facets from [`2026-12-25-wifi-stack-throughput-stability-baseline.md`](../plans/2026-12-25-wifi-stack-throughput-stability-baseline.md) Section 8.5 pass in order:

1. **Facet 1 (Host Quality & Policy)**: `cargo fmt`, `cargo clippy -D warnings`, `cargo test --workspace --locked`, `smoltcp-seam` feature tests, `cargo deny check`, `cargo xtask verify-pure-rust --allow-phase1`, `cargo xtask verify-invariants`, and `google_rust_audit.py --strict` (`0` errors / `0` warnings).
2. **Facet 2 (Miri UB)**: `cargo +nightly miri test` across `esp32-cam-ll`, `esp32-cam-conversions`, `esp32-cam-types`, `esp32-cam-bootloader`, `esp32-cam-rf-clock`, `esp32-cam-wpa2`, `esp32-cam-wifi-mac`, and `klipper-cam-fw` (`telemetry` & `spsc_drain`) -> `0` UB, `0` leaks.
3. **Facet 3 (Xtensa Build, Size & ELF Diff)**: `cargo +esp clippy -D warnings`, `cargo +esp build --features provisioning-ap --release --locked`, `cargo xtask build-bootloader`, `espflash save-image`, and `readelf -SW` / `readelf -sW` diff against `elf_probe5_zeroshift` (confirming `run_post_wifi_server_loop <= 24,000 B`, `.bin <= 1,186,640 B`, raw `.text <= 1,042,229 B`, raw `.rodata <= 81,812 B`, `DRAM <= 262,136 B`, `IRAM <= 51,056 B`, and logging exact `StaMacCore` addresses).
4. **Facet 4 (Host-Proxy `GLB-046`)**: 5-pass host `--release` benchmark across all 83 metrics against `docs/benchmarks/wifi_performance_floor_host_glb046.json` (no host metric drops; strictly labeled `HOST_PROXY_CANDIDATE_ONLY`).
5. **Facet 5 (Independent Challenger Audit)**: Fresh read-only Challenger subagent review of the complete Wave 11 diff (`0` unresolved HIGH/MEDIUM findings).
6. **Facet 6 (Combined-First User-Approved USB Flash & Passive Serial)**: Implement and verify Workstreams 1, 2, and 3 as three separate commits first, then request **one** user flash confirmation via `ask_question` + `### Proposal Summary` for the combined Wave 11 image over `/dev/serial/by-id/usb-1a86_USB_Serial-if00-port0` (`MAC d4:d4:da:5a:e7:3c`), verify `app_sha256`, and restore passive serial (`TIOCMGET=0x0000`, `DTR=0, RTS=0`, `HUPCL` off). Use the three per-workstream commits for single-variable silicon bisect only if Facet 7 or 8 fails.
7. **Facet 7 (4/4 Bimodal Check + Paired `A1 -> B -> A2` Six-Phase Silicon Suite)**: Run a `4/4` solo bimodal check on Wave 11 confirming `ampdu_partial_ba <= 8.11%` across all `4` passes (`0` bimodal flips), then run `33c5292` (`A1`) -> Wave 11 (`B`) -> `33c5292` (`A2`) back-to-back on `172.22.1.55` with no external Port 81 viewer, matching BSSID, channel, `|ΔRSSI| <= 2.0 dB`, and `|ΔJPEG_bytes| <= 15.0%` across Phases 0–5.
8. **Facet 8 (User-Approved Dual Pareto Gate)**:
   - **Gate 8A (Live Paired `A1/A2` vs. `B`)**: Build `paired_baseline_33c5292.json` from the live `A1`/`A2` runs of `33c5292` for all RF-sensitive throughput, latency-tail, and MAC link metrics combined with the locked deterministic footprint, RAM, and error bounds from `docs/benchmarks/wifi_performance_floor_silicon.json` (setting `hot_symbol_shift_bytes = 0` once Wave 11 passes the `4/4` bimodal gate), then run `python3 ~/.gemini/config/scripts/verify_pareto_claim.py --baseline paired_baseline_33c5292.json --candidate wave11_hw.json --require-paired-aba --assert-no-degradation --markdown`. Only `exit 0` (`PARETO_BETTER_VERIFIED`) certifies Wave 11.
   - **Gate 8B (Static Floor Hard-Bounds Audit)**: Confirm directly against `docs/benchmarks/wifi_performance_floor_silicon.json` and `docs/benchmarks/wifi_performance_floor_host_glb046.json` that `.bin <= 1,186,640 B`, `.text <= 1,042,229 B`, `.rodata <= 81,812 B`, `DRAM <= 262,136 B`, `IRAM <= 51,056 B`, `free_dram >= 81,920 B`, `free_psram >= 1,283,272 B`, `0` reboots, `0 B` heap drift, `0` across all `10` HW error counters, `0` Miri UB, `0` Clippy warnings, and all `83` host `GLB-046` metrics hold or improve. Never edit `wifi_performance_floor_*.json` until Gate 8A + Gate 8B pass AND the user explicitly approves floor promotion.

---

## 6. Explicit Decisions Made vs. Left to the Builder

### User-Confirmed Policy Decisions (Resolved During Builder Check)
- **Approach A (Strict `P-2` Floor)**: Preserve `.bin <= 1,186,640 B`, `DRAM <= 262,136 B`, and `IRAM <= 51,056 B` without moving `StaMacCore` into IRAM0.
- **`StaMacCore` Shift Resolution**: Accept a shifted Flash address once the combined Wave 11 image clears a mandatory `4/4` solo silicon bimodal gate (`ampdu_partial_ba <= 8.11%`), updating `metadata.elf_hot_symbols` only after `PARETO_BETTER_VERIFIED` paired certification and user floor-promotion approval.
- **Dual Certification Baseline (Facet 8)**: Evaluate RF/throughput/latency/MAC metrics against live same-session paired `A1/A2` (`33c5292`) runs while checking deterministic footprint, RAM, hardware errors, and `83` host `GLB-046` metrics directly against the static Dec 26 floor JSON files.
- **Strict Raw Section Zero-Growth Bounds**: Enforce raw `.text <= 1,042,229 B` and `.rodata <= 81,812 B` alongside `.bin <= 1,186,640 B` by reclaiming duplicate cold error/teardown code in `main.rs` during Workstream 1.

### Technical Calls Made by the Architect (For User Verification While Reading)
- **Combined-first silicon testing with commit-level bisect**: Implement and verify Workstreams 1, 2, and 3 as three separate clean commits, then request one USB flash approval for the combined Wave 11 image; use the three per-workstream commits to bisect on silicon only if the bimodal check or Facet 8 fails.
- **Zero-loss chunked/staggered UART0 diagnostics**: Preserve 100% of `Heartbeat` and `[AMPDU]` telemetry fields (Invariant 69) while eliminating Core 0 UART busy-wait stalls by staggering both logs onto separate ticks and splitting each `> 96 B` log into `<= 96 B` chunks paced against the `128 B` UART0 TX FIFO (`UART0_STATUS_REG` `0x3FF4_001C`).
- **`/status` JSON schema stays unchanged in Wave 11**: Keep the exact `/status` JSON contract so `http.rs` golden tests and the locked `570.58 ns` `http_status_json_ns_per_req` host metric remain untouched.
- **Post-certification sibling sync**: After Wave 11 passes silicon certification, mirror `crates/esp32-cam-wifi-mac/src/{smoltcp_phy.rs,tx_adapt.rs,controller.rs}` changes into sibling `esp32-wifi-mac-rs`.

### Left to the Implementation Plan / Builder
- Exact Rust helper signatures and parameter structs for the 6 outlined `#[cold]` functions and the 3 deduplicated cold error/teardown helpers in `main.rs` (keeping clippy `too_many_arguments` at `0` warnings).
- Exact `ESP32_LINKALL_X` section wildcard pattern for `*(.text.cold .text.cold.*)` at the tail of `.text`.
- Exact host benchmark/test assertions in `wifi_pipeline_perf.rs`, `wifi_baseline_perf.rs`, and `telemetry.rs` unit tests.
- Exact micro-pacing inside `controller.rs` RX descriptor reload so empty-ring poll latency stays `<= 6.91 ns`.
