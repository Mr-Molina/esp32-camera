# Wave 11 Wi-Fi Silicon Optimization Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (native execution in `/goal` mode) or superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver measurable live `ESP32-WROVER-DEV` Wi-Fi throughput, latency-tail, and link-stability gains over locked floor `33c5292` with `PARETO_BETTER_VERIFIED` (`exit 0`) on paired `A1 -> B -> A2` silicon runs and no floor drops across all five Pareto dimensions.

**Architecture:** Three independently bisect-able workstreams (saved as patches/ELFs in `scratch/`, combined for a single hardware certification pass) attack the four real silicon bottlenecks on `33c5292`: (1) outline six cold branches out of `51.6 KB` `run_post_wifi_server_loop` into `.text.cold` plus deduplicate repeated cold error/teardown paths so `.text <= 1,042,229 B` and `.rodata <= 81,812 B`; (2) remove Core 0 UART0 busy-wait stalls with staggered/chunked zero-loss logs, upgrade `measure_stack_hwm_volatile` to `u32` word scans with a `1,000 ms` `/status` cache, bound `poll_net_burst` to `1.5 ms`, and add three-tier saturation SPSC draining; (3) add single-reread `ampdu_hw_ba_miss` latch recovery, adaptive `RtsPolicy` backoff under heavy contention, `WON_STEP_UP = 3` MCS7 recovery, and post-drain `rx_reload_deferred` capture in `controller.rs`.

**Tech Stack:** Bare-metal `#![no_std]` Rust (`1.99.1` host, `+nightly` Miri, `+esp` `xtensa-esp32-none-elf`), `esp-hal 1.3.0`, `smoltcp-seam`, `esp32-cam-wifi-mac`, `klipper-cam-fw`, `espflash`, `verify_pareto_claim.py`.

**Spec:** `docs/superpowers/specs/2026-12-26-wave11-wifi-silicon-optimization-design.md`

## Global Constraints

- Hard footprint floor (`P-2`, user-confirmed strict raw section bounds): `.bin <= 1,186,640 B`, raw Flash `.text <= 1,042,229 B`, raw Flash DROM `.rodata <= 81,812 B`, static DRAM (`.data + .bss`) `<= 262,136 B`, IRAM `<= 51,056 B`, live `free_dram >= 81,920 B`, live `free_psram >= 1,283,272 B`, bootloader `<= 28,672 B`.
- `[profile.release]` (`lto = "fat"`, `opt-level`, `codegen-units`), `Cargo.toml`, `Cargo.lock`, `.claude/settings.json`, and `docs/benchmarks/wifi_performance_floor_*.json` remain untouched.
- Pure-Rust repo: zero `.py`/`.sh`/`.c`/`.cpp`/`.h`/`.S` files added anywhere in `esp32-camera` (`cargo xtask verify-pure-rust --allow-phase1` exit `0`).
- Safety & style: `0` Clippy warnings (`-D warnings` host & Xtensa), `0` Miri UB / leaks, `0` `google_rust_audit.py --strict` errors/warnings on edited Rust files, `cargo xtask verify-invariants` `8/8 PASS`, two-part `// JUSTIFICATION:` + `// SAFETY:` on any `unsafe`, `#![forbid(unsafe_code)]` preserved in `spsc_drain.rs`.
- No feature stripping (Invariant 69): preserve `/status` JSON schema, `Heartbeat` and `[AMPDU]` fields, roaming, OTA, `/control`, stack guard skip `[60..64]`, and cold-boot watchdogs.
- `StaMacCore` shift gate (user-approved): shifted Flash addresses require `4/4` solo silicon passes at `ampdu_partial_ba <= 8.11%` before paired `A1 -> B -> A2` certification.
- Dual Pareto gate (user-approved): Gate 8A (`verify_pareto_claim.py --baseline paired_baseline_33c5292.json --candidate wave11_hw.json --require-paired-aba --assert-no-degradation` exit `0`) + Gate 8B (all deterministic bounds against `wifi_performance_floor_silicon.json` & `wifi_performance_floor_host_glb046.json`).
- Hardware safety: restore passive serial (`TIOCMGET=0x0000`, `DTR=0, RTS=0`, `HUPCL` off) after every USB flash; never commit or push unless asked.

## Review Focus

1. Unaligned base pointer or short length (`len < 4`, `len == 60`, `len == 63`, `len == 64`, `len == 65`) passed to `measure_stack_hwm_volatile`, or a modified byte at lane `0..3` inside a `u32` word or right before/after `[60..64]` stack guard — must return exact byte offset with zero unaligned `u32` reads (pinned in Task 2 Miri unit tests).
2. `SpscFrameAssembler` + `drain_pass_budget` called with `ring_capacity = 1, 2, 3, 31` or `pending_chunks > ring_capacity` — integer division `ring_capacity / 4` can yield `0`, which must not accidentally promote empty/light rings into heavy drain when `pending_chunks == 0` (pinned in Task 2 `spsc_drain.rs` unit tests).
3. `poll_net_burst` cycle-budget wraparound across `u32::MAX -> 0` `ccount()` boundary — must use `wrapping_sub` and always finish iteration `0` before enforcing `POLL_NET_BURST_MAX_CYCLES` (pinned in Task 2 host-testable helper unit test).
4. `BurstRatePolicy` `WON_STEP_UP = 3` under `weak_snr` (real low SNR where MCS5 has marginal occasional wins) — must keep `final_mcs == 4` without upward oscillation or throughput drop (pinned in Task 3 `wifi_baseline_perf.rs` `tx_adapt_weak_snr` test).
5. `smoltcp_phy.rs` single-reread `ampdu_hw_ba_miss` guard when `hw_ba == ampdu_prev_hw_ba` is genuinely stale (no new BlockAck arrived) — must still increment `ampdu_hw_ba_miss` and schedule burst retry rather than silently dropping pending subframes (pinned in Task 3 `smoltcp_phy.rs` unit tests).

---

### Task 1: Workstream 1 — Cold-Path Extraction, Code-Size Reclamation & `.text.cold` Tail Placement

**Files:**
- Modify: `crates/klipper-cam-fw/build.rs:154-162`
- Modify: `crates/klipper-cam-fw/src/main.rs:6195-8240`

**Interfaces:**
- Produces:
  - `ESP32_LINKALL_X` `.text` section placing `*(.text.cold .text.cold.*)` after `*(.literal.* .text .text.*)`.
  - Cold outlined helpers in `main.rs` (`#[cold] #[inline(never)] #[cfg_attr(target_arch = "xtensa", link_section = ".text.cold")]`):
    - `confirm_static_ip_if_pending(...)`
    - `teardown_p80_socket(...)`
    - `abort_ota_with_reply(...)`
    - `step_ota_streaming_socket(...)`
    - `step_incremental_roam_and_check(...)`
    - `handle_wifi_disconnected_and_ip_mode(...)`
    - `apply_pending_camera_controls(...)`
    - `check_scheduled_reboot(...)`

- [ ] **Step 1: Add `.text.cold` tail placement to `ESP32_LINKALL_X` in `crates/klipper-cam-fw/build.rs`**
  Place `*(.text.cold .text.cold.*)` immediately after `*(.literal.* .text .text.*)` inside `.text : ALIGN(4)` while keeping all existing wildcards and `INCLUDE "esp_hal_text_radio.x"` unchanged.

- [ ] **Step 2: Deduplicate repeated cold error/teardown blocks and extract the 6 cold helpers out of `run_post_wifi_server_loop` in `crates/klipper-cam-fw/src/main.rs`**
  Group shared mutable loop references into small private Xtensa context structs (`OtaStepCtx`, `RoamStepCtx`, `P80TeardownCtx`) so every outlined helper stays well under Clippy's `too_many_arguments` limit and reclaims duplicate inline `write_ota_error_response` / `write_http_error(503, ...)` / teardown code. Preserve exact control-flow and watchdog semantics.

- [ ] **Step 3: Build Xtensa release image and verify Workstream 1 footprint & section bounds**
  Run:
  ```bash
  cargo +esp clippy --target xtensa-esp32-none-elf -Zbuild-std=core,alloc --workspace --features klipper-cam-fw/provisioning-ap --release --locked -- -D warnings
  cargo +esp build --target xtensa-esp32-none-elf -Zbuild-std=core,alloc -p klipper-cam-fw --features provisioning-ap --release --locked
  espflash save-image --chip esp32 target/xtensa-esp32-none-elf/release/klipper-cam-fw /home/console-admin/.gemini/antigravity/brain/0c84a9eb-1cbd-4ea5-8359-61c4c8bfe1e6/scratch/fw_w11_ws1.bin
  ```
  Check with `readelf -SW` & `readelf -sW`: `run_post_wifi_server_loop <= 24,000 B`, `.bin <= 1,186,640 B`, `.text <= 1,042,229 B`, `.rodata <= 81,812 B`, DRAM `<= 262,136 B`, IRAM `<= 51,056 B`. Save `scratch/w11_ws1.patch` and `scratch/elf_w11_ws1` for bisectability.

---

### Task 2: Workstream 2 — Core 0 Tail Spikes, Zero-Loss Staggered UART0, Word-Aligned Stack HWM & Three-Tier SPSC Drain

**Files:**
- Modify: `crates/klipper-cam-fw/src/telemetry.rs:852-905` (+ tests)
- Modify: `crates/klipper-cam-fw/src/spsc_drain.rs:14-100` (+ tests)
- Modify: `crates/klipper-cam-fw/src/main.rs:2146-2205`, `6197-6256`, `7471-7520`, `7710-7745`, `8205-8238`
- Modify: `crates/klipper-cam-fw/tests/wifi_pipeline_perf.rs`

**Interfaces:**
- Produces:
  - `pub unsafe fn measure_stack_hwm_volatile(base: *const u8, len: usize) -> u32` (4-byte aligned `u32` interior scan preserving `[60..64]` guard skip and exact byte offset).
  - `pub const SPSC_STREAM_URGENT_PASSES: usize = 8;` and three-tier `drain_pass_budget(p81_active, pending_chunks, ring_capacity, in_frame) -> Result<usize, SpscDrainError>` (guarding `quarter = (ring_capacity / 4).max(1)` and `half = (ring_capacity / 2).max(1)` so `pending_chunks == 0` stays `SPSC_STREAM_LIGHT_PASSES`).
  - `pub fn poll_net_burst_budget_exceeded(start_ccount: u32, now_ccount: u32, max_cycles: u32) -> bool` (host-testable wraparound-safe cycle budget check in `telemetry.rs`).
  - Staggered zero-loss UART0 diagnostic emitter (`<= 96 B` halves paced against `UART0_STATUS_REG` `TXFIFO_CNT <= 32`, deferred during active Port 81/80 TX up to `60 s` cap, keeping 100% of `Heartbeat` and `[AMPDU]` fields).

- [ ] **Step 1: Write failing unit tests for `measure_stack_hwm_volatile` edge alignments/lanes, three-tier `drain_pass_budget`, and wraparound-safe cycle budget**
  Add unit tests in `telemetry.rs` (`test_stack_hwm_u32_alignment_guard_and_byte_lanes`, `test_cycle_budget_wraparound`) and `spsc_drain.rs` (`adaptive_budget_three_tier_and_tiny_ring_edges`).

- [ ] **Step 2: Run targeted host tests to confirm the new assertions fail before implementation**
  Run: `cargo test --target x86_64-unknown-linux-gnu -p klipper-cam-fw --lib -- test_stack_hwm_u32_alignment adaptive_budget_three_tier test_cycle_budget_wraparound`
  Expected: FAIL (missing `SPSC_STREAM_URGENT_PASSES` / old two-tier budget / missing helper).

- [ ] **Step 3: Implement `u32` word-aligned `measure_stack_hwm_volatile`, three-tier `drain_pass_budget`, and `main.rs` Core 0 tail fixes**
  - `telemetry.rs`: Peel unaligned head bytes to 4-byte boundary (`(ptr as usize) & 3`), scan aligned `u32` words against `0xA5A5_A5A5` (skipping `[60..64]` when `len >= 64`), inspect exact mismatched byte lane inside first non-`0xA5A5_A5A5` word, and scan tail bytes. Keep two-part `// JUSTIFICATION:` + `// SAFETY:` comments.
  - `spsc_drain.rs`: Add `SPSC_STREAM_URGENT_PASSES = 8`, use `quarter = (ring_capacity / 4).max(1)` and `half = (ring_capacity / 2).max(1)` so `pending_chunks >= half` -> `8`, `in_frame || pending_chunks >= quarter` -> `4`, else `1`. Maintain `#![forbid(unsafe_code)]` and `>= 2.0` `ensure` density.
  - `main.rs`:
    1. Cache `core1_stack_hwm` for `STACK_HWM_CACHE_MS = 1_000` on `GET /status` (`last_stack_hwm_ms` / `cached_core1_stack_hwm`).
    2. Bound `poll_net_burst` iterations `1..16` with `POLL_NET_BURST_MAX_CYCLES = 240 * 1_500` (`1.5 ms`), always running iteration `0`, and skip bottom-of-loop `poll_net_burst` when `flushed_p81 && net_device.rx_queue_len() == 0 && !p80_did_work`.
    3. Defer `phy_run_tx_pwctrl_bg()` when `p80_tx_active` is true (honoring the `20_000 ms` hard cap).
    4. Call `drain_core1_spsc_to_triple` after the Port 80 socket loop whenever `p80_did_work` is true.
    5. Replace inline `[AMPDU]` / `Heartbeat` `println!` with `emit_periodic_diagnostics(...)` (`#[cold] #[inline(never)] #[cfg_attr(target_arch = "xtensa", link_section = ".text.cold")]`) that staggers `[AMPDU]` and `Heartbeat` (`>= 50 ms` apart), defers while `p81_tx_off < p81_tx_len || p80_tx_active` (up to `60_000 ms` cap), and writes two `<= 96 B` halves only when `UART0_STATUS_REG` bits `[23:16]` (`TXFIFO_CNT`) `<= 32` (`>= 96 B` free in `128 B` HW FIFO).

- [ ] **Step 4: Run host tests, Miri UB check, and `wifi_pipeline_perf` release check**
  Run:
  ```bash
  cargo test --target x86_64-unknown-linux-gnu -p klipper-cam-fw --locked
  cargo +nightly miri test --target x86_64-unknown-linux-gnu -p klipper-cam-fw --lib -- telemetry::tests spsc_drain::tests
  cargo test --release --target x86_64-unknown-linux-gnu -p klipper-cam-fw --test wifi_pipeline_perf --locked -- --nocapture --test-threads=1
  ```
  Expected: `0` failures, `0` Miri UB, `spsc_59kb_ring_full_aborts == 0`, no host metric drops. Save `scratch/w11_ws2.patch`.

---

### Task 3: Workstream 3 — Live MAC RX-Rescue, HW BlockAck Miss & Link-Adaptation Tuning

**Files:**
- Modify: `crates/esp32-cam-wifi-mac/src/smoltcp_phy.rs:1998-2016` (+ unit tests)
- Modify: `crates/esp32-cam-wifi-mac/src/tx_adapt.rs:143-252`, `325-350` (+ unit tests)
- Modify: `crates/esp32-cam-wifi-mac/src/controller.rs:1675-1742` (+ unit tests)
- Verify: `crates/esp32-cam-wifi-mac/tests/wifi_baseline_perf.rs`

**Interfaces:**
- Produces:
  - Single-reread BlockAck latch check in `DriverTxState::poll_ampdu_in_flight` (`smoltcp_phy.rs`): if `Completed` and `ba_acked == 0` with `hw_ba == self.ampdu_prev_hw_ba`, run `compiler_fence(Ordering::SeqCst)` + one second `read_tx_blockack(AcVo)` and re-evaluate `process_block_ack`.
  - Adaptive `RtsPolicy` contention backoff (`PROBE_INTERVAL_HIGH_CONTENTION = 32` when `self.protected.beats(&self.direct, 8, 25)`).
  - Faster MCS7 recovery in `BurstRatePolicy` (`WON_STEP_UP = 3`).
  - Post-drain `take_rx_reload_deferred()` capture in `WifiController::poll_inner` (`controller.rs`) so deferred RX DMA reloads raised during the `IsrRawRxQueue` drain loop execute immediately in the same `poll_inner` tick.

- [ ] **Step 1: Write failing unit tests for all four MAC behaviors**
  - `smoltcp_phy.rs`: `test_ampdu_hw_ba_late_latch_reread_recovers` (stale 1st BA read, fresh 2nd read -> `ampdu_hw_ba_miss == 0`) and `test_ampdu_hw_ba_persistent_stale_still_counts_miss_and_retries` (both reads stale -> `ampdu_hw_ba_miss == 1` + retry scheduled).
  - `tx_adapt.rs`: `test_rts_policy_doubles_probe_interval_under_heavy_contention` and `test_burst_rate_recovers_mcs7_in_three_wins_without_weak_snr_oscillation`.
  - `controller.rs`: `test_poll_inner_reloads_rx_deferred_raised_during_isr_queue_drain`.

- [ ] **Step 2: Run targeted `esp32-cam-wifi-mac` tests to confirm new tests fail**
  Run: `cargo test --target x86_64-unknown-linux-gnu -p esp32-cam-wifi-mac --lib -- test_ampdu_hw_ba_late_latch test_rts_policy_doubles_probe test_burst_rate_recovers_mcs7 test_poll_inner_reloads_rx_deferred`
  Expected: FAIL.

- [ ] **Step 3: Implement the four surgical changes in `smoltcp_phy.rs`, `tx_adapt.rs`, and `controller.rs`**
  Keep changes minimal, zero new `unsafe`, zero heap allocations, and zero extra static DRAM (`<= 262,136 B`) or IRAM (`<= 51,056 B`).

- [ ] **Step 4: Run `esp32-cam-wifi-mac` tests, Miri UB check, and `wifi_baseline_perf` release check**
  Run:
  ```bash
  cargo test --target x86_64-unknown-linux-gnu -p esp32-cam-wifi-mac --locked
  cargo +nightly miri test --target x86_64-unknown-linux-gnu -p esp32-cam-wifi-mac --lib -- tx_adapt::tests ampdu_hw_ba_late_latch ampdu_hw_ba_persistent_stale
  cargo test --release --target x86_64-unknown-linux-gnu -p esp32-cam-wifi-mac --test wifi_baseline_perf --locked -- --nocapture --test-threads=1
  ```
  Expected: `0` failures, `0` Miri UB, `tx_adapt_weak_snr_final_mcs == 4`, all `tx_adapt_*_goodput_kbps >=` locked floor, `rx_empty_peek_ns_per_iter <= 6.91 ns`. Save `scratch/w11_ws3.patch`.

---

### Task 4: Facets 1–8 Verification, Challenger Audit, Silicon Flash & Dual Pareto Certification

**Files:**
- Artifact: `/home/console-admin/.gemini/antigravity/brain/0c84a9eb-1cbd-4ea5-8359-61c4c8bfe1e6/wifi_wave11_improvements_report.md` (with mandatory `## Pareto Verdict & Trade-offs / Confounds`)
- Scratch outputs: `scratch/fw_wave11.bin`, `scratch/elf_wave11`, `scratch/w11_host_metrics.json`, `scratch/w11_bimodal_4pass.json`, `scratch/w11_aba_results.json`, `scratch/paired_baseline_33c5292.json`, `scratch/wave11_pareto_candidate.json`

- [ ] **Step 1: Run Facets 1–3 (Host gates, Miri, `google_rust_audit.py --strict`, Xtensa build, `readelf` footprint & symbol audit)**
  Confirm exit `0` across `cargo fmt`, `cargo clippy -D warnings` (host & Xtensa), `cargo test --workspace --locked`, `smoltcp-seam` feature tests, `cargo deny check`, `cargo xtask verify-invariants` (`8/8 PASS`), `cargo xtask verify-pure-rust --allow-phase1`, Miri (`0` UB), `google_rust_audit.py --strict` (`0/0` on edited files), and `readelf -SW`: `run_post_wifi_server_loop <= 24,000 B`, `.bin <= 1,186,640 B`, `.text <= 1,042,229 B`, `.rodata <= 81,812 B`, DRAM `<= 262,136 B`, IRAM `<= 51,056 B`. If `.text` or `.rodata` exceeds floor, reclaim additional duplicate cold code in `main.rs` before moving on.

- [ ] **Step 2: Run Facet 4 (5-pass `GLB-046` host benchmarks across all 83 metrics)**
  Compare against `docs/benchmarks/wifi_performance_floor_host_glb046.json` using median stats (never `min()` under `loadavg > 2.0`). Require no host metric drops (labeled strictly `HOST_PROXY_CANDIDATE_ONLY`).

- [ ] **Step 3: Run Facet 5 (Independent Challenger audit)**
  Launch a fresh read-only Challenger subagent (`TypeName: "research"`, `<= 15 steps / <= 90s`) on the complete Wave 11 diff. Fix any HIGH/MEDIUM findings and re-run Facets 1–4.

- [ ] **Step 4: Run Facet 6 & 7A (USB flash Wave 11 + passive serial + mandatory `4/4` solo silicon bimodal check)**
  Flash `scratch/fw_wave11.bin` to `ota_0` (`0x20000`) over `/dev/serial/by-id/usb-1a86_USB_Serial-if00-port0` (`MAC d4:d4:da:5a:e7:3c`), restore passive serial (`cargo xtask ensure-serial-passive --no-http-check`, confirm `TIOCMGET=0x0000`), verify live `app_sha256`, and run `4` back-to-back 20 s solo passes confirming `ampdu_partial_ba <= 8.11%` on `4/4` passes (`0` bimodal flips). If a bimodal flip (`> 15%`) occurs, bisect `WS1`/`WS2`/`WS3` patches to isolate and resolve before proceeding.

- [ ] **Step 5: Run Facet 7B & Facet 8 (Paired `A1 [33c5292] -> B [Wave 11] -> A2 [33c5292]` Six-Phase Silicon Suite + Dual Pareto Gate)**
  Flash `scratch/fw_probe5_zeroshift.bin` (`33c5292`, `A1`), restore passive serial, run Phases 0–5; flash `scratch/fw_wave11.bin` (`B`), restore passive serial, run Phases 0–5; flash `scratch/fw_probe5_zeroshift.bin` (`33c5292`, `A2`), restore passive serial, run Phases 0–5 (then re-flash the winning verified Wave 11 image to `ota_0` and restore passive serial once certified!).
  Synthesize `paired_baseline_33c5292.json` (median of `A1`/`A2` for RF/throughput/latency/MAC + locked static bounds from `docs/benchmarks/wifi_performance_floor_silicon.json`) and run:
  ```bash
  python3 ~/.gemini/config/scripts/verify_pareto_claim.py --baseline scratch/paired_baseline_33c5292.json --candidate scratch/wave11_pareto_candidate.json --require-paired-aba --assert-no-degradation --markdown
  ```
  Must exit **`0`** (`PARETO_BETTER_VERIFIED`, `0` confounds, no metric drops) AND pass Gate 8B static floor audit. If any single metric drops (`exit != 0`), diagnose, fix or drop the offending sub-change, re-verify Facets 1–8, and repeat until `PARETO_BETTER_VERIFIED` (`exit 0`) is earned.

- [ ] **Step 6: Write Wave 11 report artifact (`wifi_wave11_improvements_report.md`) with `## Pareto Verdict & Trade-offs / Confounds`**
  Verify clean passive serial, zero hardware errors, zero reboots, `wifi_performance_floor_*.json` untouched (until user asks to promote), and emit `<!-- GOAL_COMPLETE -->`.
