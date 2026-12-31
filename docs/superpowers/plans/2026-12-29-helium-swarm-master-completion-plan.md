# ESP32-Camera Master Completion & Helium Swarm Implementation Plan

## External Reviewer Handoff & Wave 13 Status (2026-12-31)

This section summarizes the uncommitted Wave 13 state on `master` (HEAD `01bec7d`) for external review. No commit or push occurred.

### Merged & Verified Deliverables on `master`

- **Stage `S1` (Audit Fixes & Fuzz Targets)**: Whole-repo audit repairs landed across `esp32-cam-bootloader/src/otadata.rs`, `esp32-cam-wifi-mac/src/{ampdu_tx,ap_fsm,ba_reorder,controller,frames_80211,irq,lmac_mmio,power_save,rate_ctrl,smoltcp_phy,sta_fsm,tx_adapt}.rs`, `klipper-cam-fw/{Cargo.toml,build.rs,src/http.rs,src/main.rs,src/ota.rs,src/server/net_poll.rs,tests/http_keepalive_tests.rs,tests/wp09_build_policy.rs}`, and `smoltcp-seam/src/wire/ip.rs`. Standalone `fuzz/` holds `fuzz/Cargo.toml` and `9` fuzz targets.
- **Stage `S2` (Pure-Rust Verification Tooling)**: `crates/xtask` provides `certify-silicon`, `elf-audit`, `pareto-check`, `verify-invariants`, `verify-pure-rust`, and `ensure-serial-passive` (`crates/xtask/src/{certify_silicon,certify_silicon_io,cli,elf_audit,verify_invariants}.rs` and `crates/xtask/tests/cli_parity.rs`).
- **Stage `S3` Attempt 9 (`mod 0x4000` Cache De-Conflict)**: Within-zone `.text` de-conflict cut hot `mod 0x4000` cache-set overlap by `-66.3%` (`25,653 B -> 8,647 B`). Anchors stayed exact: `_app_pre_start = 0x400ead40`, `_sta_tx_done_start = 0x40155930`, `_sta_poll_tick_start = 0x4015da28`, and `0 B` drift across all `10` locked symbols.
- **Stage `S4` (Annex J & Hardening — merged in parallel by `@helium-buildrs-pin`)**: Task 12 adds IEEE 802.11-2016 Annex J vectors in `crates/esp32-cam-wpa2/src/kdf.rs` and `crates/esp32-cam-wpa2/src/crypto/ccm.rs`. Task 13F adds the RFC 9619 `qdcount != 1` guard in `crates/klipper-cam-fw/src/captive_net.rs`, an IE TLV bounds test in `crates/esp32-cam-wifi-mac/src/ap_fsm.rs`, and a JPEG EOI tail test in `crates/esp32-cam-hal/src/driver.rs`.

### Silicon Certification Status (`GLB-038`, Invariants `P-1` & `P-2`)

**Do NOT treat Wave 13 as certified.** Both runs exited `2` (`REGRESSION_BLOCKED`, `FIRMWARE_REGRESSION` on Gate 8A). `AMPDU_TX_HW_CERTIFIED` stays `false`, both Wave 11 floor JSONs stay untouched, and `172.22.1.55` stays on clean locked Wave 11 (`811220d`).

| Run (Gitignored Log Dir) | Legs / Wall Time | Payload / RSSI (A / B) | `partial_ba%` (A -> B) | `p1_sub_ack%` (A -> B) | `p1_hw_ba_miss` | `ring_full` P1/P2/P3 (A -> B) | `wifi_rx_rescues` P1/P2/P3 (A -> B) | `p3_gap_max_ms` (A -> B) | Verdict |
|---|---|---|---|---|---|---|---|---|---|
| **Attempt 8** (`target/certify-silicon/wave13_attempt8_drift/`) | `6` / `1,098.11 s` (`18m18s`) | `53.6 / 53.4 KB`; `-61.0 / -61.0 dBm` | `19.30 -> 46.37` (`+27.07 pp`) | `78.03 -> 71.96` | `0 -> 1` | `16/42/126 -> 0/0/0` (`-100%`) | `2/29/14 -> 0/0/0` (`-100%`) | `541.9 -> 311.3` (`-42.55%`) | `REGRESSION_BLOCKED` (`15/29/17`, `1` confound) |
| **Attempt 9** (`target/certify-silicon/wave13_attempt9_drift/`) | `7` `--trailing-a` / `1,022.57 s` (`17m03s`) | `52.6 / 52.5 KB`; `-60.5 / -59.0 dBm` | `17.76 -> 44.59` (`+26.83 pp`) | `78.39 -> 69.67` | `0 -> 0` | `4/33.5/123 -> 0/0/0` (`-100%`) | `0/2/23.5 -> 0/0/0` (`-100%`) | `488.35 -> 316.0` (`-35.29%`) | `REGRESSION_BLOCKED` (`12/24/25`, `1` confound) |

All `13/13` legs across Attempt 8 (`6`) and Attempt 9 (`7`) booted cleanly with zero reboots (`reboots_during_suite = 0`).

### Root-Cause Commit-Boundary Isolation & `/3strikes` Vault Reference

1. **`.text` `mod 0x4000` layout falsified**: Attempt 9 cut hot `mod 0x4000` overlap by `-66.3%` (`25,653 B -> 8,647 B`), yet `partial_ba` delta moved only `-0.24 pp` (`+27.07 -> +26.83 pp`).
2. **`811220d..01bec7d` cleared**: Commit `01bec7d` (`Wave 12AC`, `fw_wave12ac.bin` `1,168,400 B`, `.agents/sessions.md:15-29`) reached `8.27%` `partial_ba` (`+2.22 pp` vs `6.05%`) on `61.8 KB` frames (`36` improved / `23` parity / `2` regressed / `0` confounds). That clears `PsramVaddrMode::LowHigh`, `POOL1`, `core1_write_chunk_to_slot`, and `48 TU / 62 ms` EDCA lifetime.
3. **Regression window narrowed to `01bec7d -> Wave 13` (`+8,000 B` `.bin`: `1,168,400 -> 1,176,400 B` in `wave13_gate8a`)**:
   - Note: `wave13_txp78_s4` (`1,177,856 B`, `text = 1,034,901`, `drom = 80,808`, `free_psram = 1,283,048`) hit `B1 = 35.78%`, `B2 = 8.51%`, `B3 = 6.19%`, while smaller builds stayed `28.52..48.67%` across `14/14` `B` legs. Wave 11 (`811220d`) itself hit `33.00..43.04%` on `5/9` `A1` legs before dropping to `5.58..9.48%` on `A2..A4`.
   - Vault reference: `[[ESP32 Classic Within-Zone mod 0x4000 Cache De-Conflict and Dual-Core POOL1 PSRAM Contention]]`.

### Ranked `01bec7d -> Wave 13` STA Runtime Candidates

1. **Zero-copy pre-staged A-MPDU TX path**: `crates/esp32-cam-wifi-mac/src/smoltcp_phy.rs:1443-1474,1763-1790,1921-1964,1975-2192,2437,2572,2756-2860,3766-3845`, `sta_fsm.rs:2559-2689`, `ampdu_tx.rs:414-500,693,798,907`, `frames_80211.rs:1730-1797`, `controller.rs:2379-2386,3363-3385`. Sends `8` subframes on `MCS <= 5` downward probes (`1/24` bursts) instead of `6` because `max_sub.min(6)` only caps `top_up_ampdu_window_from_wmm` (`L2694`), while `submit_pending_ampdu` (`L2458-2466`) sends all `cnt <= 8` frames.
2. **Flash linker layout & Zone 1/3 reorder**: `crates/klipper-cam-fw/build.rs:157-255` and `src/main.rs` section tags (`.hot.text.{loop,pnd,diag,tail}`, `.text.boot_cold`, `16` symbols moved into Zone 3, `ALIGN(32) + 172 -> + 12`, Zone 1 bound `0x400dc259 -> <= 0x400dc800`). Attempt 9 did not revert Zone 1 or Zone 3.
3. **RX reload lock & second post-TX reload pass**: `crates/esp32-cam-wifi-mac/src/lmac_mmio.rs:44-54,2668-2745` (`MMIO_RMW_LOCK` across up to 2x `pulse_rx_reload_locked(256)`) and `controller.rs:1755-1965` (`take_rx_reload_deferred()` after `drain_wmm_tx_queue()`).
4. **SPI0 HT burst IRAM quiesce**: `crates/esp32-cam-wifi-mac/src/lmac_mmio.rs:483,3367-3445`, `irq.rs:691-701`, `smoltcp_phy.rs:43-74,2557-2564`. Not the sole cause (`wave13_attempt3` had no quiesce and hit `33.77..39.33%`; `wave13_txp78_s4` had quiesce and hit `B2 = 8.51%`, `B3 = 6.19%`).
5. **TCP window shrink & fair P80/P81 interleaving**: `crates/klipper-cam-fw/src/server/net_poll.rs:11-23,296-393` and `src/main.rs:2313-2360,5893-5998,6899-6935,8258-8455,8533-8590,8863-9167` (`TCP_MSS_BYTES` `1426 -> 1460`, `TCP_BATCH_SEGMENTS` `64 -> 24`, `91,264 -> 35,040 B` `-61.6%`, `11,680 B` fair turn).
6. **`RtsPolicy` backoff & `BurstRatePolicy` SoA**: `crates/esp32-cam-wifi-mac/src/tx_adapt.rs:147-215,241-525` (`PROBE_INTERVAL` `16 -> 32` when leading by `> 25%`; SoA `88 B` matches `811220d` with `ht_sgi_20 = false`).

### 4-Step Single-Variable Bisection Plan (External Reviewer)

1. Isolate `01bec7d..worktree` and run a paired `A/B` silicon check of clean `01bec7d` vs `811220d` to confirm `~8.27%` `partial_ba` today.
2. Add back `server/net_poll.rs` + `tx_adapt.rs` alone and measure `partial_ba`.
3. Add back `lmac_mmio.rs` + `controller.rs` (`reload_rx_dma_ring`, `service_rx_reload_deferred`, `quiesce_spi0_during_ht_burst`) alone and measure `partial_ba`.
4. Add back the zero-copy `try_stage_ampdu_writer` path (`smoltcp_phy.rs`, `sta_fsm.rs`, `ampdu_tx.rs`, `frames_80211.rs`) and `build.rs` Zone 1/3 changes separately, plus record a `rem` (`1..7`) histogram at `smoltcp_phy.rs:2298`.

---

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Certify Wave 13 Attempt 4 as `PARETO_BETTER_VERIFIED` against the locked Wave 11 (`811220d`) silicon floor, close IEEE 802.11-2016 Annex J vectors, optional audit hardening, and sibling-repository parity, and execute Phases 3D–3E to ship a 100% pure-Rust zero-C-blob firmware via an autonomous `Gemini Helium` swarm.

**Architecture:** Work is partitioned into five DAG stages (`S1` through `S5`) executed strictly by bounded `Gemini Helium` swarm workers (`<= 4` target files, `<= 15` tool steps, `<= 120s` wall-clock; hard ceiling `25` steps / `180s`). Stages `S1`, `S2`, `S4` Task 13 (`13A–13E` + `12/12` Medium repairs + Attempt 3 PSRAM/LLVM-LTO fixes), and Stage `S3` Task 10A (`/3strikes` Phase 4 silicon research + Obsidian vault note `[[ESP32 SPI0 Cache-Bus HT A-MPDU Contention and Sporadic MJPEG Pacing]]`) are complete. The **Coordinator performs zero direct code, test, build, or doc edits**—it only maintains `.swarm/plan.json` (`swarm_pane`), dispatches and integrates `workspace: "share"` Helium authors and `workspace: "inherit"` gate verifiers, enforces human `ask_question` / terminal `### Proposal Summary` gates, and monitors the single approved `certify-silicon` hardware command that exceeds the `180s` subagent ceiling.

**Tech Stack:** Rust `1.99.1` (`#![no_std]` bare-metal workspace, 16 crates + standalone `fuzz/`), `esp` Xtensa toolchain (`xtensa-esp32-none-elf`, `-Zbuild-std=core,alloc`), `nightly` Miri, `smoltcp 0.13.1` seam, `espflash 4.6+`, pure-Rust `cargo xtask` (`verify-invariants`, `verify-pure-rust`, `elf-audit`, `pareto-check`, `certify-silicon`, `ensure-serial-passive`), and REA/Ghidra binary analysis (Stage `S5`).

**Spec:** `docs/superpowers/plans/2026-12-25-wifi-stack-throughput-stability-baseline.md`, `docs/benchmarks/wifi_performance_floor_silicon.json`, `docs/benchmarks/wifi_performance_floor_host_glb046.json`, `docs/superpowers/plans/2026-11-25-code-review-repair-handoff-plan.md`, `docs/superpowers/plans/2026-11-20-wifi-sta-wpa2-data-plane-handoff-plan.md`, and `docs/superpowers/plans/2026-11-14-rea-full-rust-firmware-plan.md`.

## Global Constraints

- **Swarm-Only Division of Labor (Zero Coordinator Hand-Coding)**:
  - **Helium Workers Own All Work**: Every Rust/TOML/CI/doc edit, unit test, Miri run, Xtensa build, `elf-audit`, `pareto-check`, REA extraction, and sibling-repo sync MUST run inside named `Gemini Helium` swarm workers (`swarm(action="add")`).
  - **Coordinator Owns Orchestration & Human Gates Only**: The Coordinator writes `.swarm/plan.json`, posts briefs, integrates clean diffs from `workspace: "share"` workers onto `master`, kills finished `share` workers (`swarm(action="kill")`), presents `ask_question` / terminal `### Proposal Summary` (`Mode: Live Write`) gates to the user, and launches ONLY the user-approved `~13.3m` 7-leg `certify-silicon` background process (`WaitMsBeforeAsync: 10000`, `NotificationTimeoutSeconds: 300`) that cannot fit inside a `<= 180s` subagent turn (`Invariant 68`), immediately delegating post-run `pareto-check` + leg audit back to `helium-pareto-verifier`.
- **Branch & Git Policy (`CLAUDE.md`)**: Work on `master` (HEAD `01bec7d` + uncommitted Wave 13 & Stage `S4` repairs). Never force-push. Never commit or push unless the user explicitly asks. Leave unstaged `.claude/settings.json` untouched. Do not change `Cargo.lock` until Stage `S5` (`Phase 3E`).
- **Pure-Rust Gate**: Never create `.py`, `.sh`, `.c`, `.cpp`, `.h`, or `.S` files outside `.git/`, `target/`, and `.agents/` (`cargo --locked xtask verify-pure-rust --allow-phase1` rejects them). Use `cargo --locked xtask pareto-check` for shell Pareto checks; never reference `.gemini/config` or `.env.local` in shell commands.
- **Immutable Floor Lock (`Project Invariants P-1 & P-2`)**: Never edit, lower values, or widen tolerances in `docs/benchmarks/wifi_performance_floor_silicon.json` or `docs/benchmarks/wifi_performance_floor_host_glb046.json`. Cap all pre-silicon claims at `HOST_PROXY_CANDIDATE_ONLY`.
- **Hardware & RF Isolation (`Invariants 66, 69, 70, 71, 72`)**: Non-hardware Helium workers MUST NEVER run `espflash flash`, `espflash write-bin`, `espflash monitor`, `cargo xtask ota-deploy`, `cargo xtask ensure-serial-passive`, `cargo xtask certify-silicon` (without `--dry-run`), or `ping`/`curl` against `172.22.1.55`. Keep `GPIO 16` pull-up (`0x2B00`), default `PsramCacheF40mS40m`, zero boot-time flash I/O before `WifiController::new()`, and `GPIO 4` input-only (`OV2640 Y2`).
- **LLVM `-O3` Fat-LTO & Xtensa Zone 1–6 Layout Rules (`[[Xtensa LLVM O3 Fat-LTO Inlining and Loop-Unroll Code-Size Cliffs]]`)**:
  - Keep `[profile.release]` in root `Cargo.toml` frozen (`Invariant 68`).
  - Pair cold functions/trait methods (`EspFlashAdapter::{read_aligned, erase_range, write_aligned}`, `park_frame_pool_for_flash`, `control_params_request_save`, `drive_gm1_client_slot`) with `#[cold] #[inline(never)]`.
  - Keep `#[inline(never)]` on `submit_pending_ampdu`, `wmm_tx_queue_len`, `reload_rx_dma_ring`, and `finish_beacon_or_probe_ies` so restoring `quiesce_spi0_during_ht_burst` cannot inline `submit_pending_ampdu` into Zone 1 `.hot.text` (`<= 0x400dc800`) or shift Zone 3/4 anchors (`_app_pre_start == 0x400ead40`, `StaMacCore == 0x40155930 / 0x4015da28`).
  - Never pass raw `RUSTFLAGS="-C link-arg=-Wl,-Map=..."` from the main checkout; dump maps via `cargo +esp rustc --bin klipper-cam-fw ... -- -C link-arg=-Wl,-Map=/tmp/out.map`.
- **Safety-Critical & Google Rust Style (`C-1..C-18`, `GRS-001..GRS-012`)**: Zero `unwrap()`, `expect()`, `panic!()`, `todo!()`, or `unreachable!()` in non-test code. Zero new `#[allow(...)]`. Keep `#![forbid(unsafe_code)]` in `http.rs`, `ota.rs`, `net_poll.rs`, and `port80.rs`. Every touched `unsafe` block requires `// JUSTIFICATION:` above `// SAFETY:`. Never self-approve `// DEVIATION` comments or add Cargo features (`R8-9`) / non-test `#[cfg]` (`R8-8`) without prior user `ask_question` approval (`D-1..D-4`). Keep modified functions `<= 60` lines and loops constant-bounded (`R2-2`).
- **Helium Subagent Execution Bounds (`Invariants 34 & 68`)**:
  - Every `swarm(action="add")` brief MUST include `Execution Bounds: <= 15 tool steps, <= 120s wall-clock (hard ceiling 25 steps / 180s), <= 4 target files`.
  - Concurrent code-editing workers MUST use `workspace: "share"` (and isolated `CARGO_TARGET_DIR=/tmp/esp32-helium-<worker>` cleaned before exit per `Invariant 13`) to avoid `target/.cargo-lock` contention. Note: `swarm(action="share")` copies tracked git state; if `master` holds uncommitted edits, the Coordinator MUST verify or sync the worker's `2–4` target files before/after patching.
  - Prepend `/home/console-admin/.rustup/toolchains/esp/xtensa-esp-elf/esp-16.2.0_20260914/xtensa-esp-elf/bin` to `PATH` for Xtensa commands. Pass `WIFI_SSID=ci-placeholder WIFI_PASS=ci-placeholder-pass WIFI_OTA_TOKEN=ci-placeholder-ota-token-not-for-devices` ONLY on `!provisioning-ap` CI checks.

## Review Focus

1. **`80 MHz SPI0` Flash/PSRAM contention + `19.5 dBm` TX power dual requirement**: Both `WIFI_MAX_TX_POWER_QDBM = 78` (`main.rs:3081`) AND `.iram1.text` `quiesce_spi0_during_ht_burst` (`lmac_mmio.rs` + `smoltcp_phy.rs`) must stay active together; removing either drives `cumulative_ampdu_partial_ba_pct` from `6.19–8.51%` to `34.2–39.3%` across all B legs (pinned in Task 10B-1).
2. **Phase 2 sporadic Port 80 snapshot vs Phase 3 sustained saturation**: Sporadic Port 80 snapshots (`>= 500 ms` idle gap during Port 81 15 FPS MJPEG) must yield up to `80 ms` (`P80_SPORADIC_YIELD_MAX_MS = 80`) so active Port 81 frames finish with `phase2_gap_max_ms <= 140 ms` and `0` gaps `> 150 ms`, while sustained snapshots (`< 500 ms` gap, Phase 3) use `select_fair_p80_p81_burst` `11,680 B` turns (`-18.8%` `phase3_gap_max_ms`, pinned in Task 10B-2).
3. **Zero PSRAM & Static DRAM Drift on Timeout Telemetry (`M-8` / `P-2`)**: `ampdu_quiesce_timeouts: u32` in `DriverTxState` must pack into the 7-byte alignment hole after `ampdu_auto_disabled: bool` (`0 B` `size_of::<DriverTxState>()` growth) so `live_free_psram_bytes` stays at `1,283,312 B` (`+40 B` above floor, pinned in Task 10B-1).
4. **External host CPU contention (`lms-rs`) & `180s` Subagent Ceiling (`Invariant 68`)**: Pre-flight `loadavg <= 3.00` alone does not prevent `lms-rs` spikes, and a 7-leg silicon run (`~13.3m`) exceeds the `180s` worker cap; split pre-flight (`helium-silicon-preflight`), Coordinator-monitored background `certify-silicon`, and post-run verification (`helium-pareto-verifier`) in Task 10C.
5. **Miri `4,096`-Round PBKDF2 Timeout & Phase 3D/3E Seam Consumer Completeness**: Guard `4,096`-iteration Annex J.4.1 PBKDF2 tests with `#[cfg_attr(miri, ignore)]` (`Task 12`), obtain user `DEVIATION R8-9`/`R8-8` approval before adding temporary `pure-rust-phy` (`Task 15`), and update `crates/esp32-cam-wifi-mac/Cargo.toml` + `phy_bridge.rs` when deleting `esp-wifi-sys-*` seams (`Task 16`).

---

## Roadmap Ledger, Graveyard, & Helium Swarm Roster (`2026-12-30` Update)

### Completed vs Open Stages

| Stage / Tasks | Status | Verified Evidence (`2026-12-30`) |
|---|---|---|
| **Stage `S1` (Tasks 1–6)** | `[DONE — UNCOMMITTED]` | Zone 2->5 `.text.boot_cold` + `Aes128Key2x` `mod 32 == 8` pin, `net_poll` non-stall tests, `HwCcmpQosParams` (zero `#[allow]`), `RtsPolicy`/`BurstRatePolicy` `88 B`, `M-10..M-12` + `H-2` non-masking tests all green. |
| **Stage `S2` (Tasks 7–9)** | `[DONE — UNCOMMITTED]` | Bootloader + invariants green; CI `/tmp/ci_wave13_attempt3.bin` (`1,167,904 B`, `-10,128 B`) & device `/tmp/cand_wave13_attempt3.bin` (`1,176,432 B`, `-1,600 B`, `.text -267 B`, `DRAM -12 B`, `IRAM -288 B`, `0` violations); Wave 11 `/tmp/base_wave11_811220d.bin` on device (`DTR=0, RTS=0`). |
| **Stage `S4` Task 13 (`13A–13E` + `12/12` Mediums)** | `[DONE — UNCOMMITTED]` | All 5 audit streams + all `12/12` Medium fixes + `4` `fuzz/` targets + `wmm_tx_queue_len` pre-staged fix + `ApMacCore` PSRAM shrink (`1,283,312 B`, `+40 B` on silicon) + LLVM `-O3` Zone 1/2/3/5 outlines applied and verified. |
| **Stage `S3` Task 10A (`/3strikes` Phase 4)** | `[DONE — 2026-12-30]` | Redacted brief `scratch/deep_research_brief_silicon.md` + local `flash` research + Obsidian note `[[ESP32 SPI0 Cache-Bus HT A-MPDU Contention and Sporadic MJPEG Pacing]]` saved; `/3strikes` code-edit freeze lifted. |
| **Stage `S3` Tasks 10B–10C, 11** | **`[NEXT — SWARM WAVE 1]`** | Parallel `helium-wifi-quiesce` (`10B-1`) + `helium-fw-p80-yield` (`10B-2`) -> `helium-attempt4-gates` (`10B-3`) -> quiet-host human-approved 7-leg silicon (`10C`) -> `M-7`/`H-4` + `40m` soak + `AMPDU_TX_HW_CERTIFIED` (`11`). |
| **Stage `S4` Closure (Tasks 12, 13F, 14)** | `[SWARM WAVE 1/2]` | `helium-wpa2-annexj` (`Task 12`) + `helium-low-fuzz` (`Task 13F`) can run in parallel `share` workspaces alongside `10B-1`/`10B-2` (merged onto `master` **after** `Task 10C` certifies Attempt 4 so Attempt 4 stays single-purpose!), followed by `helium-sync-{wifi,cam,boot}` + `helium-docs-hygiene` (`Task 14`). |
| **Stage `S5` (Tasks 15–16)** | `[QUEUED — GATED ON S3]` | Phase 3D `crates/esp32-cam-wifi-phy` (`helium-rea-phy`, `helium-phy-{bb,i2c,cal,txpwr}`, `helium-phy-link`) + silicon A/B (`Task 15`), then Phase 3E seam deletion (`helium-seam-purge`, `helium-pure-gates`, `Task 16`). |

### Graveyard of Falsified Wave 13 Silicon Hypotheses (DO NOT REPEAT)

| Attempt / Run Dir | Hypothesis Tested | Silicon Outcome | Ruling |
|---|---|---|---|
| **Attempt 1** (`wave13_gate8a`) | Cut `WIFI_MAX_TX_POWER_QDBM` `78 -> 60` (`15.0 dBm`) with `quiesce_spi0 = ON` | `partial_ba = 34.24%` (`34.33 / 34.24 / 32.92%`); host `loadavg 18.88/25.88` | **DISPROVEN.** Keep `WIFI_MAX_TX_POWER_QDBM = 78` (`19.5 dBm`). |
| **Attempt 2** (`wave13_txp78_s4`) | `txp = 78` + `quiesce_spi0 = ON` + `S4` Mediums + `P80_SPORADIC_YIELD_MAX_MS = 0` (`loadavg = 0.42`, `0` confounds) | `19` improved / `35` parity (`sub_ack` `86.6/84.7/89.4%`, `hw_ba_miss = 0`, `phase3_gap_max -18.8%`, `partial_ba = 8.51%`, `B3 = 6.19%`), **7 regressed**: PSRAM `-224 B`, `.text +981 B`, Phase 5 status, `phase2_gap_max = 153.9 ms` (`1` gap `> 150 ms`) | **PARTIAL.** Proves `txp = 78` + `quiesce_spi0 = ON` RF baseline; PSRAM/`.text` later fixed in Attempt 3; `P80_SPORADIC_YIELD_MAX_MS = 0` breaks Phase 2. |
| **Attempt 3** (`wave13_attempt3`) | Remove `quiesce_spi0_during_ht_burst` at `txp = 78` (expecting it to fix `phase2_gap_max_ms`), plus PSRAM/`.text`/`wmm_tx_queue_len` fixes | PSRAM **`+40 B`** (`1,283,312 B`), `.text -267 B`, `wifi_rx_rescues = 0/0/0`, Phase 5 p95 parity; **RF collapsed** (`partial_ba = 35.79%`, `sub_ack -13..-25%`, `hw_ba_miss = 2`) and **`phase2_gap_max = 150.8 ms` (`1` gap `> 150 ms`) stayed broken** | **DISPROVEN.** `quiesce_spi0_during_ht_burst` did NOT cause Phase 2 gaps and IS essential for HT A-MPDU RF. Restore it in Attempt 4 alongside sporadic P80 yield. |

### Helium Swarm Roster & Wave Schedule

| Swarm Wave | Worker Roster Name | Workspace | Max Files | Bounds | Responsibility |
|---|---|---|---:|---|---|
| **Wave A (Parallel)** | `helium-wifi-quiesce` | `share` | `2` | `<= 15` steps / `120s` | Task `10B-1`: TDD + restore `.iram1.text` `quiesce_spi0_during_ht_burst` & `0 B` PSRAM timeout counter |
| **Wave A (Parallel)** | `helium-fw-p80-yield` | `share` | `2` | `<= 15` steps / `120s` | Task `10B-2`: TDD + restore `P80_SPORADIC_YIELD_MAX_MS = 80` & 3 Port 80 snapshot yield gates |
| **Wave A (Parallel, Staged)** | `helium-wpa2-annexj` | `share` | `2` | `<= 15` steps / `120s` | Task `12`: IEEE 802.11-2016 Annex J vectors + CCMP AAD/Nonce single-path audit (**hold merge until `10C` passes**) |
| **Wave B (Sequential)** | `helium-attempt4-gates` | `inherit` | `0` (RO/build) | `<= 15` steps / `150s` | Task `10B-3`: Host, Miri, dual-Xtensa builds, `elf-audit --assert-floor-bounds`, `certify-silicon --dry-run` |
| **Wave C (Human-Gated)** | `helium-silicon-preflight` | `inherit` | `0` (RO/HW) | `<= 10` steps / `90s` | Task `10C-1/2`: Quiet-host check (`lms-rs` idle), `ensure-serial-passive`, `certify-silicon --preflight-only` |
| **Wave C (Human-Gated)** | `helium-pareto-verifier` | `inherit` | `0` (RO/HW) | `<= 10` steps / `90s` | Task `10C-3`: Post-run `xtask pareto-check` (paired + floor), leg audit, trailing `ensure-serial-passive` |
| **Wave D (Post-`10C`)** | `helium-optin-clean` | `share` | `3` | `<= 12` steps / `120s` | Task `11A`: Apply user `M-7`/`H-4` disposition + `elf-audit` |
| **Wave D (Post-Soak)** | `helium-cert-grad` | `share` | `4` | `<= 15` steps / `120s` | Task `11B`: Graduate `AMPDU_TX_HW_CERTIFIED = true` + verified `[DHCP-WAIT]` disposition + `elf-audit` |
| **Wave E (Parallel)** | `helium-low-fuzz` | `share` | `3` | `<= 12` steps / `120s` | Task `13F`: Selected `13A–13E` Low guards (`ap_fsm`, `captive_net`, `driver`) + `elf-audit` |
| **Wave E (Parallel)** | `helium-sync-wifi` | `inherit` | `<= 4` crates | `<= 15` steps / `120s` | Task `14A`: Sync & test `/home/console-admin/Github/esp32-wifi-mac-rs` |
| **Wave E (Parallel)** | `helium-sync-cam` | `inherit` | `<= 4` crates | `<= 15` steps / `120s` | Task `14B`: Sync & test `/home/console-admin/Github/esp32-camera-rs` |
| **Wave E (Parallel)** | `helium-sync-boot` | `inherit` | `2` crates | `<= 12` steps / `120s` | Task `14C`: Sync & test `/home/console-admin/Github/esp32-rust-bootloader` |
| **Wave E (Sequential)** | `helium-docs-hygiene` | `inherit` | `2` | `<= 12` steps / `90s` | Task `14D`: Update `CLAUDE.md` & `wave13_code_audit.md`, clean `/tmp` maps (`Invariant 13`) |
| **Wave F (Stage `S5`)** | `helium-rea-phy` + `helium-phy-{bb,i2c,cal,txpwr,link}` | `share` | `<= 3` each | `<= 15` steps / `120s` | Task `15`: REA `libphy.a` (`254` syms) -> `crates/esp32-cam-wifi-phy` + Zone 6 branch + silicon A/B |
| **Wave G (Stage `S5`)** | `helium-seam-purge-{a,b,c}` + `helium-pure-gates` | `share` / `inherit` | `<= 4` each | `<= 15` steps / `150s` | Task `16`: Delete `esp-wifi-sys-*` seams & `c_compat_fmt`, strict `verify-pure-rust`, 14-shard Miri, final sign-off |

---

## Stage S1 — Wave 13 Linker Unblock, Audit Closure, & Regression Tests (`[COMPLETED]`)

> **Status (`2026-12-30`):** Completed in uncommitted `master` tree. Workers MUST preserve all `#[cold] #[inline(never)]` and `#[inline(never)]` annotations on `EspFlashAdapter`, `park_frame_pool_for_flash`, `submit_pending_ampdu`, `wmm_tx_queue_len`, `reload_rx_dma_ring`, `drive_gm1_client_slot`, `finish_beacon_or_probe_ies`, and `control_params_request_save`.

- [x] **Task 1 (`helium-fw-linker`)**: Boot-only helpers in `.text.boot_cold`, `EspFlashAdapter::read_aligned` & `abort_ota_with_error` kept out of `.text.boot_cold` (`-1,089 B` Zone 5 relief), `Aes128Key2x::encrypt_rounds` (`mod 32 == 8`) pinned in `crates/klipper-cam-fw/build.rs`.
- [x] **Task 2 (`helium-fw-netpoll`)**: `TCP_MAX_INFLIGHT_BYTES` / `TCP_ENQUEUE_CHUNK_BYTES` assertions and `ack_wait_idle_enqueue_peer_never_starves_active_peer` in `crates/klipper-cam-fw/src/server/net_poll.rs`.
- [x] **Task 3 (`helium-wifi-sta-frames`)**: `HwCcmpQosParams` (zero `#[allow]`) in `frames_80211.rs`; `H-3`, `H-4` (`ht_sgi_20` default-off), and `M-9` (`restore_pending_pm0_exit`) in `sta_fsm.rs` / `power_save.rs`.
- [x] **Task 4 (`helium-wifi-adapt`)**: Symmetric `RtsPolicy`, `BurstRatePolicy::active_arm()` (`88 B`), bounded `.get`/`.get_mut` in `tx_adapt.rs`, and accurate `AmpduTxError` mapping in `ampdu_tx.rs`.
- [x] **Task 5 (`helium-wifi-phy-ctrl`)**: `L-6`, `M-10`, `M-11`, `L-7`, `M-12` (`RxEthQueue::peek_at`), plus `WifiController::wmm_tx_queue_len` (`controller.rs:2380-2392`) counting pre-staged `tx_ba().pending_count()`.
- [x] **Task 6 (`helium-xtask-io`)**: `H-2` passive-serial non-masking (`0` proactive/post-timeout DTR/RTS pulses) and `L-10` chunked boot-log parsing in `crates/xtask/src/certify_silicon_io.rs`.

---

## Stage S2 — Pre-Silicon Verification Matrix & Baseline Preparation (`[COMPLETED]`)

- [x] **Task 7 (`helium-xtensa-audit`)**: Bootloader (`28,000 / 28,672 B`), invariants, CI `/tmp/ci_wave13_attempt3.bin` (`1,167,904 B`, `-10,128 B`), and device `/tmp/cand_wave13_attempt3.bin` (`1,176,432 B`, `flash_text_bytes = 1,033,653 B` `-267 B`, `DRAM = 262,124 B` `-12 B`, `IRAM = 50,568 B` `-288 B`, `0` violations).
- [x] **Task 8 (`helium-miri-a` & `helium-miri-b`)**: Pure-Rust Miri shards passed (`0` UB).
- [x] **Task 9 (`helium-floor-prep`)**: Feature-matrix Clippy, `smoltcp-seam` RTT test, Wave 11 baseline `/tmp/base_wave11_811220d.{bin,elf}` (`1,178,032 B`, SHA-256 `99024e07cb8e...`), and `certify-silicon --dry-run` (`2x` 7-leg ETA = `26.6m`).

---

## Stage S3 — Wave 13 Attempt 4 Swarm Restoration & Live Silicon Certification

### Task 10A: Strike-3 Live-Silicon Phase 4 — Free Local Deep Research & Vault Note (`[COMPLETED]`)

- [x] **Step 1 & Step 2 (`2026-12-30`)**: Saved redacted 5-part silicon brief (`scratch/deep_research_brief_silicon.md`), completed local `flash` technical synthesis, and persisted compliant PARA vault note `[[ESP32 SPI0 Cache-Bus HT A-MPDU Contention and Sporadic MJPEG Pacing]]` (`/home/console-admin/Documents/Ideas/Resources/Research/Hardware & Electronics/ESP32 SPI0 Cache-Bus HT A-MPDU Contention and Sporadic MJPEG Pacing.md`). `/3strikes` code-edit freeze is **lifted**.

---

### Task 10B-1: Restore `.iram1.text` `quiesce_spi0_during_ht_burst` & Zero-PSRAM Timeout Counter (`helium-wifi-quiesce`)

**Execution Bounds:** `<= 15` tool steps, `<= 120s` wall-clock (hard ceiling `25` steps / `180s`), `2` target files, `workspace: "share"`. (Sync uncommitted `master` copies of these 2 files into the `share` workspace first if `share` starts from committed `01bec7d`.)

**Files:**
- Modify: `crates/esp32-cam-wifi-mac/src/lmac_mmio.rs:482-498`, `3367-3375`, `5725+` (tests)
- Modify: `crates/esp32-cam-wifi-mac/src/smoltcp_phy.rs:1435-1448`, `1458-1540`, `2399-2520`

**Interfaces:**
- Produces on `LmacHal<C: crate::hal::ChipLmacHal, B: WifiMmioBus>` in `crates/esp32-cam-wifi-mac/src/lmac_mmio.rs`:
  ```rust
  /// Parks Core 0 inside `.iram1.text` while an HT A-MPDU burst is in flight on
  /// `slot` (up to `max_wait_us` scaled by `cpu_mhz`) so Core 0 triggers zero
  /// `40 MHz SPI0` Flash/PSRAM refills during 64-QAM transmission (`M-15`).
  ///
  /// Scope: Silences Core 0 non-ISR `SPI0` fetches only; returns `true` as soon
  /// as hardware asserts `TX_DONE_STATUS_REG`, `TX_ERR_STATUS_REG`, or
  /// `WIFI_IRQ_NOTIFY::is_tx_slot_done_or_timeout(slot)`, or `false` on timeout.
  // DEVIATION R5-1: File-wide assertion ratio in lmac_mmio.rs is below 2.0 under S-5, and bool timeout indicator cannot use ? assertions. Approved by Jose Molina on 2026-12-14.
  // DEVIATION R6-4: Public visibility retained for workspace benchmarks and telemetry tests. Approved by Jose Molina on 2026-12-14.
  #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
  #[inline(never)]
  pub fn quiesce_spi0_during_ht_burst(
      &self,
      slot: regs::HwTxSlot,
      max_wait_us: u32,
      cpu_mhz: u32,
  ) -> bool
  ```
  - **Xtensa `.iram1.text` body (`#[cfg(target_arch = "xtensa")]`, matching Attempt 2 `0x40087e34` `80 B` footprint `<= 288 B` IRAM budget)**:
    - Return `true` immediately if `!C::is_esp32_classic() || max_wait_us == 0 || cpu_mhz == 0`.
    - Precompute `done_mask = regs::tx_done_slot_mask(slot)`, `err_mask = regs::tx_timeout_slot_mask(slot) | regs::tx_coll_slot_mask(slot)`, `budget_cycles = max_wait_us.saturating_mul(cpu_mhz)`, and `start = xtensa_read_ccount()` (`lmac_mmio.rs:484`).
    - Loop `for _ in 0..MAX_QUIESCE_POLL_ITERS` (`const MAX_QUIESCE_POLL_ITERS: u32 = 600_000;`, `R2-2`): read `regs::TX_DONE_STATUS_REG` (`0x3FF7_3CC8`) and `regs::TX_ERR_STATUS_REG` (`0x3FF7_3CC0`) via direct `core::ptr::read_volatile` (with `// JUSTIFICATION:` + `// SAFETY:`, enforcing `M-15` zero Flash dispatch) plus `.iram1.text` `crate::irq::WIFI_IRQ_NOTIFY.is_tx_slot_done_or_timeout(slot)` (`irq.rs:698`); return `true` if any is non-zero/true; break and return `false` if `xtensa_read_ccount().wrapping_sub(start) >= budget_cycles`.
  - **Non-Xtensa host/Miri body (`#[cfg(not(target_arch = "xtensa"))]`)**:
    - Return `true` if `!C::is_esp32_classic() || max_wait_us == 0 || cpu_mhz == 0`.
    - Bound `const HOST_MAX_QUIESCE_POLLS: u32 = 256;` (`#[cfg(miri)] const HOST_MAX_QUIESCE_POLLS: u32 = 32;`) with `max_polls = max_wait_us.saturating_mul(cpu_mhz).div_ceil(240).clamp(1, HOST_MAX_QUIESCE_POLLS)`, polling `self.bus.read_reg(regs::TX_DONE_STATUS_REG) & done_mask != 0 || self.bus.read_reg(regs::TX_ERR_STATUS_REG) & err_mask != 0 || crate::irq::WIFI_IRQ_NOTIFY.is_tx_slot_done_or_timeout(slot)` and returning `false` on timeout.
- Produces in `crates/esp32-cam-wifi-mac/src/smoltcp_phy.rs`:
  - Pack `pub(crate) ampdu_quiesce_timeouts: u32` right after `pub(crate) ampdu_auto_disabled: bool` (`smoltcp_phy.rs:1436`, inside the 7-byte alignment hole before `ampdu_reenable_after_ms: u64` -> **`0 B` growth in `size_of::<DriverTxState>()`**; initialize to `0` in `init_in_place_with_external_tx` and all `DriverTxState` initializers).
  - At the end of `#[inline(never)] fn submit_pending_ampdu` (`smoltcp_phy.rs:2517`, **keep `#[inline(never)]`!**), right after `self.ampdu_in_flight = Some((subframe_cnt, self.now_ms));`:
    ```rust
    if rate.is_ht() {
        let wait_us = airtime_us.saturating_add(350).min(2_350);
        if !self.lmac.quiesce_spi0_during_ht_burst(
            crate::regs::HwTxSlot::AcVo,
            wait_us,
            240,
        ) {
            self.ampdu_quiesce_timeouts = self.ampdu_quiesce_timeouts.saturating_add(1);
        }
    }
    ```

- [ ] **Step 1: Write failing unit tests first (`TDD RED`)**

Add `quiesce_spi0_during_ht_burst_returns_immediately_when_tx_done_and_counts_timeout` in `lmac_mmio.rs` / `smoltcp_phy.rs` asserting:
1. `quiesce_spi0_during_ht_burst(HwTxSlot::AcVo, 2_350, 240)` returns `true` when `TX_DONE_STATUS_REG` bit 0, `TX_ERR_STATUS_REG` timeout/collision bits, or `WIFI_IRQ_NOTIFY` latch is set, and returns `false` when all stay `0`.
2. `ampdu_quiesce_timeouts` increments by `1` on an uncompleted HT burst and stays `0` on legacy (`!rate.is_ht()`) or completed HT bursts, and `size_of::<DriverTxState<Esp32Chip, MockWifiMmioBus, DynamicWifiDma>>()` is unchanged (`0 B` PSRAM delta).

- [ ] **Step 2: Run targeted test to confirm `RED` failure, then implement & verify `GREEN` + Miri**

```bash
CARGO_TARGET_DIR=/tmp/esp32-helium-quiesce cargo test -p esp32-cam-wifi-mac --lib --locked -- quiesce_spi0 && \
CARGO_TARGET_DIR=/tmp/esp32-helium-quiesce cargo clippy -p esp32-cam-wifi-mac --all-targets --locked -- -D warnings && \
CARGO_TARGET_DIR=/tmp/esp32-helium-quiesce cargo +nightly miri test --locked -p esp32-cam-wifi-mac --lib -- quiesce_spi0 && \
rm -rf /tmp/esp32-helium-quiesce
```
Expected: `RED` before Step 3 implementation, `GREEN` (`0` warnings, `0` UB) after implementation.

---

### Task 10B-2: Restore Hybrid `80 ms` Sporadic Port 80 Yield (`helium-fw-p80-yield`)

**Execution Bounds:** `<= 15` tool steps, `<= 120s` wall-clock (hard ceiling `25` steps / `180s`), `2` target files, `workspace: "share"` (runs **in parallel** with `Task 10B-1`).

**Files:**
- Modify: `crates/klipper-cam-fw/src/server/net_poll.rs:42-46`, `364-378`, `593-605`, `785-789`
- Modify: `crates/klipper-cam-fw/src/main.rs:169-176`, `5893-5908`, `5974-5989`, `6891-6915`

**Interfaces:**
- Produces in `crates/klipper-cam-fw/src/server/net_poll.rs` (`#![forbid(unsafe_code)]`; already re-exported by `crates/klipper-cam-fw/src/server/mod.rs:22`):
  ```rust
  pub const P80_SPORADIC_YIELD_MAX_MS: u64 = 80;

  #[inline]
  #[must_use]
  pub const fn should_yield_sporadic_p80_to_p81(
      p81_tx_busy: bool,
      tx_started_ms: u64,
      now_ms: u64,
  ) -> bool {
      p81_tx_busy && now_ms.saturating_sub(tx_started_ms) < P80_SPORADIC_YIELD_MAX_MS
  }
  ```
- Consumed in `crates/klipper-cam-fw/src/main.rs`:
  - Add `should_yield_sporadic_p80_to_p81` to the existing `#[cfg(target_arch = "xtensa")] use klipper_cam_fw::server::{ ... };` import block at `main.rs:169-176` (single-module `GRS-001` import, zero host unused-import warning).
  - At all **3** Port 80 snapshot enqueue sites — `start_p80_zero_copy_snapshot` (`main.rs:5893`), `start_p80_zero_copy_snapshot_deferred` (`main.rs:5974`), and `step_p80_socket_hot` (`main.rs:6892`) — wrap the `select_fair_p80_p81_burst(...)` block with:
    ```rust
    if !(sporadic && should_yield_sporadic_p80_to_p81(p80.p81_tx_busy, st.tx_started_ms, now_u64)) {
        if let Some(plan) = select_fair_p80_p81_burst(p80.last_burst_turn, true, p80.p81_tx_busy, sporadic) {
            // existing BurstTurn::Port80 enqueue unchanged
        }
    }
    ```
  - Leave Port 81 (`main.rs:8292`) untouched.

- [ ] **Step 1: Write failing unit test first (`TDD RED`)**

In `crates/klipper-cam-fw/src/server/net_poll.rs`, add `sporadic_p80_yields_up_to_80ms_during_active_p81_while_sustained_interleaves`:
- Assert `assert_eq!(P80_SPORADIC_YIELD_MAX_MS, 80);` (runtime assert so `RED` compiles and fails before changing `net_poll.rs:45`).
- Assert `should_yield_sporadic_p80_to_p81(true, 1_000, 1_000)` and `should_yield_sporadic_p80_to_p81(true, 1_000, 1_079)` return `true`.
- Assert `!should_yield_sporadic_p80_to_p81(true, 1_000, 1_080)`, `!should_yield_sporadic_p80_to_p81(false, 1_000, 1_010)`, and `should_yield_sporadic_p80_to_p81(true, 5_000, 4_000)` (`saturating_sub == 0 < 80`) behave deterministically.
- Assert `select_fair_p80_p81_burst(BurstTurn::Port81, true, true, false)` still returns `Some(FairBurstPlan { turn: BurstTurn::Port80, max_inflight_bytes: TCP_MAX_INFLIGHT_BYTES, chunk_bytes: 11_680 })` for Phase 3 sustained saturation.

- [ ] **Step 2: Confirm `RED` failure, implement hybrid yield (updating `net_poll.rs:594-605`), & verify `GREEN`**

Note: `net_poll.rs:594-605` (`fair_p80_p81_round_robin_replaces_80ms_sporadic_stall`) currently contains `const _: () = assert!(P80_SPORADIC_YIELD_MAX_MS == 0);` and `!should_yield_sporadic_p80_to_p81(true, 1_000, 1_000)` — update that test in the `GREEN` step to assert `P80_SPORADIC_YIELD_MAX_MS == 80` and the `80 ms` sporadic yield boundary while retaining all round-robin burst assertions.

```bash
CARGO_TARGET_DIR=/tmp/esp32-helium-p80 cargo test -p klipper-cam-fw --lib --locked -- "sporadic_p80_yields|fair_p80_p81" && \
CARGO_TARGET_DIR=/tmp/esp32-helium-p80 cargo clippy -p klipper-cam-fw --all-targets --locked -- -D warnings && \
CARGO_TARGET_DIR=/tmp/esp32-helium-p80 cargo test -p klipper-cam-fw --features ota-only --locked && \
rm -rf /tmp/esp32-helium-p80
```
Expected: `RED` before implementation, `GREEN` (`0` warnings) after implementation.

---

### Task 10B-3: Integrated Host, Miri, Dual-Xtensa `elf-audit`, & Dry-Run Gate (`helium-attempt4-gates`)

**Execution Bounds:** `<= 15` tool steps, `<= 150s` wall-clock (hard ceiling `25` steps / `180s`), `0` source edits (`workspace: "inherit"` after Coordinator lands `10B-1` + `10B-2`).

- [ ] **Step 1: Execute full pre-flash verification matrix (`0` hardware access)**

```bash
export PATH="/home/console-admin/.rustup/toolchains/esp/xtensa-esp-elf/esp-16.2.0_20260914/xtensa-esp-elf/bin:$PATH"
cargo fmt --all -- --check && \
cargo clippy --workspace --all-targets --locked -- -D warnings && \
cargo test --workspace --locked && \
cargo deny check && \
cargo --locked xtask build-bootloader && \
cargo --locked xtask verify-invariants && \
cargo --locked xtask verify-pure-rust --allow-phase1 && \
cargo +nightly miri test --locked -p esp32-cam-wifi-mac --lib -- "quiesce_spi0|wmm_tx_queue_len|ap_mac_core_size" && \
WIFI_SSID=ci-placeholder WIFI_PASS=ci-placeholder-pass WIFI_OTA_TOKEN=ci-placeholder-ota-token-not-for-devices \
  cargo +esp clippy --locked --target xtensa-esp32-none-elf -Zbuild-std=core,alloc --workspace --release -- -D warnings && \
cargo +esp clippy --locked --target xtensa-esp32-none-elf -Zbuild-std=core,alloc -p klipper-cam-fw --features provisioning-ap --release -- -D warnings && \
WIFI_SSID=ci-placeholder WIFI_PASS=ci-placeholder-pass WIFI_OTA_TOKEN=ci-placeholder-ota-token-not-for-devices \
  cargo +esp build --locked --target xtensa-esp32-none-elf -Zbuild-std=core,alloc -p klipper-cam-fw --release && \
espflash save-image --chip esp32 target/xtensa-esp32-none-elf/release/klipper-cam-fw /tmp/ci_wave13_attempt4.bin && \
cp target/xtensa-esp32-none-elf/release/klipper-cam-fw /tmp/ci_wave13_attempt4.elf && \
cargo --locked xtask elf-audit --floor-json docs/benchmarks/wifi_performance_floor_silicon.json \
  --candidate-elf /tmp/ci_wave13_attempt4.elf --candidate-bin /tmp/ci_wave13_attempt4.bin --assert-floor-bounds && \
cargo +esp build --locked --target xtensa-esp32-none-elf -Zbuild-std=core,alloc -p klipper-cam-fw --features provisioning-ap --release && \
espflash save-image --chip esp32 target/xtensa-esp32-none-elf/release/klipper-cam-fw /tmp/cand_wave13_attempt4.bin && \
cp target/xtensa-esp32-none-elf/release/klipper-cam-fw /tmp/cand_wave13_attempt4.elf && \
cargo --locked xtask elf-audit --floor-json docs/benchmarks/wifi_performance_floor_silicon.json \
  --candidate-elf /tmp/cand_wave13_attempt4.elf --candidate-bin /tmp/cand_wave13_attempt4.bin --assert-floor-bounds && \
sha256sum /tmp/cand_wave13_attempt4.bin /tmp/ci_wave13_attempt4.bin && \
cargo --locked xtask certify-silicon \
  --baseline-bin /tmp/base_wave11_811220d.bin --baseline-elf /tmp/base_wave11_811220d.elf \
  --candidate-bin /tmp/cand_wave13_attempt4.bin --candidate-elf /tmp/cand_wave13_attempt4.elf \
  --floor-json docs/benchmarks/wifi_performance_floor_silicon.json --pairs 3 --trailing-a --dry-run
```
Expected (`HOST_PROXY_CANDIDATE_ONLY`): `wave11_floor_violations == 0`, `hot_symbol_shift_bytes == 0`, `iram_bytes <= 50,856` (`50,568 + ~80 = ~50,648 B`), `static_dram_bytes <= 262,136`, `flash_text_bytes <= 1,033,920`, `packaged_bin_bytes <= 1,178,032`, `0xE9` magic verified, and `cache_phase_shifts` reported to the board.

---

### Task 10C: Quiet-Host Pre-Flight, Human Approval Gate, & 7-Leg `A -> B -> A` Silicon Certification (`helium-silicon-preflight` + Coordinator Async Run + `helium-pareto-verifier`)

> **Why Task 10C Is Split Across `180s` Boundaries (`Invariant 68`):** A 7-leg `certify-silicon` run takes `~13.3m` (`2x` calibrated ETA `~26.6m`), exceeding `Invariant 68`'s `180s` subagent hard ceiling. Therefore: (1) `helium-silicon-preflight` (`<= 90s`) checks quiet host (`0` HW touch), (2) Coordinator presents terminal `### Proposal Summary` (`Mode: Live Write`) + `ask_question`, (3) post-approval `helium-silicon-preflight` runs `< 15s` serial passive + `--preflight-only`, (4) Coordinator launches the single approved `certify-silicon` background task (`WaitMsBeforeAsync: 10000`, `NotificationTimeoutSeconds: 300`) and waits reactively, and (5) `helium-pareto-verifier` (`<= 90s`) runs `xtask pareto-check` + `ensure-serial-passive` and audits all 7 leg JSONs.

- [ ] **Step 1: Quiet-Host Read-Only Check (`helium-silicon-preflight`, `0` hardware access) & Coordinator `### Proposal Summary`**

1. `helium-silicon-preflight` checks `uptime && ps -eo pid,pcpu,comm --sort=-pcpu | head -n 10` (`lms-rs` idle, `loadavg <= 2.00`). If `lms-rs` is active (`loadavg > 2.00`), report blocked so Coordinator alerts user before requesting hardware approval.
2. Coordinator emits terminal `### Proposal Summary` (`Mode: Live Write`) for `/dev/serial/by-id/usb-1a86_USB_Serial-if00-port0` and `172.22.1.55` quoting the `2x` next-checkpoint ETA (`~26.6m`; overall Stage `S3` completion unbounded pending gate pass) and awaits `ask_question` approval.

- [ ] **Step 2: Approved `< 15s` Hardware Pre-Flight (`helium-silicon-preflight`) & 7-Leg Interleaved `A1 -> B1 -> A2 -> B2 -> A3 -> B3 -> A4` Run**

```bash
cargo --locked xtask ensure-serial-passive --port /dev/serial/by-id/usb-1a86_USB_Serial-if00-port0 && \
cargo --locked xtask certify-silicon \
  --floor-json docs/benchmarks/wifi_performance_floor_silicon.json \
  --host 172.22.1.55 \
  --port /dev/serial/by-id/usb-1a86_USB_Serial-if00-port0 \
  --preflight-only
```
Then run the approved 7-leg certification:
```bash
cargo --locked xtask certify-silicon \
  --baseline-bin /tmp/base_wave11_811220d.bin \
  --baseline-elf /tmp/base_wave11_811220d.elf \
  --candidate-bin /tmp/cand_wave13_attempt4.bin \
  --candidate-elf /tmp/cand_wave13_attempt4.elf \
  --floor-json docs/benchmarks/wifi_performance_floor_silicon.json \
  --host 172.22.1.55 \
  --port /dev/serial/by-id/usb-1a86_USB_Serial-if00-port0 \
  --pairs 3 --trailing-a \
  --out-dir target/certify-silicon/wave13_attempt4
```

- [ ] **Step 3: Independent Pareto & Passive-Serial Verification (`helium-pareto-verifier`, `<= 90s`)**

```bash
cargo --locked xtask pareto-check \
  --baseline target/certify-silicon/wave13_attempt4/paired_baseline.json \
  --candidate target/certify-silicon/wave13_attempt4/paired_candidate.json \
  --require-paired-aba --assert-no-degradation && \
cargo --locked xtask pareto-check \
  --baseline docs/benchmarks/wifi_performance_floor_silicon.json \
  --candidate target/certify-silicon/wave13_attempt4/candidate_vs_floor.json \
  --require-paired-aba --assert-no-degradation && \
cargo --locked xtask ensure-serial-passive --port /dev/serial/by-id/usb-1a86_USB_Serial-if00-port0
```
Expected: `PARETO_BETTER_VERIFIED` (`exit 0`), `live_free_psram_bytes >= 1,283,272` (`1,283,312`), `phase2_gaps_over_150ms == 0`, `cumulative_ampdu_partial_ba_pct <= 8.05%` (or within paired tolerance of `A`), `0` confounds, `TIOCMGET == 0x0000` (`DTR=0, RTS=0`).

- [ ] **Step 4: Single-Variable Post-Attempt-4 Swarm Contingency (`<= 1` variable, only if quiet-host run shows an isolated residual)**

1. **Contingency 10C-1 (`phase5_status_p95_ms` / `max` only -> `helium-fw-p80-fin`)**: `certify_silicon_io.rs:401-413` sends `Connection: close` on every `GET /status`; if `step_p80_socket_hot` (`main.rs:6937-6958`) waiting for `sock80.send_queue() == 0` before `tcp_socket_close(sock80)` adds `~1.4 ms` (`1` RTT) vs Wave 11 immediate FIN piggyback (`should_close_p80_after_enqueue` in `port80.rs:402`), restore immediate FIN piggyback on single-enqueue `Connection: close` replies as a single-variable test.
2. **Contingency 10C-2 (`poll_net_burst` / `poll_net_device` cache phase only -> `helium-fw-cache-pin`)**: Pin `poll_net_burst` (`mod 32 == 12`) and `poll_net_device` (`mod 32 == 20`) in `crates/klipper-cam-fw/build.rs` Zone 1 to match Attempt 2 (`/tmp/cand_wave13_txp78.elf`).

---

### Task 11: Post-Floor Disposition (`M-7`, `H-4`), `40m` Soak, `AMPDU_TX_HW_CERTIFIED`, & `[DHCP-WAIT]` Disposition (`helium-optin-clean` + `helium-cert-grad`)

> **Prerequisite:** Task 10C certified `PARETO_BETTER_VERIFIED` (`exit 0`). Mutate **at most 1 variable** per silicon trial.

**Files (`<= 4` per worker):**
- `helium-optin-clean` (`<= 3` files, `workspace: "share"`): `crates/klipper-cam-fw/Cargo.toml`, `crates/klipper-cam-fw/src/main.rs:9348-9360`, `crates/klipper-cam-fw/tests/wp09_build_policy.rs`
- `helium-cert-grad` (`<= 4` files, `workspace: "share"`): `crates/esp32-cam-wifi-mac/src/ampdu_tx.rs:34,1201`, and (only if user confirms `[DHCP-WAIT]` diagnostic removal per `Invariant 69`) `crates/klipper-cam-fw/src/main.rs:7839`, `crates/esp32-cam-wifi-mac/src/controller.rs:1091,1602,2062,4126,4310`, `crates/esp32-cam-wifi-mac/src/smoltcp_phy.rs:3806,3829`

- [ ] **Step 1 (`Task 11A`): Coordinator `ask_question` on `M-7` & `H-4`, Executed by `helium-optin-clean`**

- **(Recommended — Fast Closure):** `helium-optin-clean` removes unused `psram-80m-s40m` and `psram-80m-s80m` feature gates from `crates/klipper-cam-fw/Cargo.toml` and `crates/klipper-cam-fw/src/main.rs:9348-9360` (closing `M-7` with zero `R8-8`/`R8-9` deviations) and keeps `ht_sgi_20` default-off (`false`).
- **(Alternative — Isolated Silicon A/B Trials):** After user approves `// DEVIATION R8-9` / `R8-8` (`D-1`), `helium-optin-clean` records the deviation comments and prepares isolated single-variable candidate ELFs for paired 3-pair `A -> B -> A` trials (plus human `0V -> 5V` cold-POR unplug/replug check for `psram-80m-s40m`), keeping only variants that exit `0` under `xtask pareto-check`.

- [ ] **Step 2 (`Task 11B`): User-Approved `>= 40m` Soak + Human `0V -> 5V` Cold-POR Check, Then `helium-cert-grad` Graduation**

1. After user-approved `>= 40m` soak (`hw_errors_total == 0`, `heap_drift_bytes == 0`) and human `0V -> 5V` standalone cold-POR check:
   - `helium-cert-grad` sets `pub const AMPDU_TX_HW_CERTIFIED: bool = true;` in `crates/esp32-cam-wifi-mac/src/ampdu_tx.rs:34` and updates `assert!(!AMPDU_TX_HW_CERTIFIED)` at `crates/esp32-cam-wifi-mac/src/ampdu_tx.rs:1201`.
   - Note on `[DHCP-WAIT]`: `net_device.take_last_connected_rx_info()` is currently called at `crates/klipper-cam-fw/src/main.rs:7839`. `helium-cert-grad` checks `crates/xtask/src/certify_silicon.rs` and removes `take_last_connected_rx_info` / `last_connected_rx_info` across `main.rs`, `controller.rs`, and `smoltcp_phy.rs` **only** if user confirms retiring that boot-diagnostic log (`Invariant 69`), verifying `size_of::<DriverTxState>()` / PSRAM headroom does not regress.
2. `helium-attempt4-gates` re-runs `xtask elf-audit --assert-floor-bounds` on both CI and `provisioning-ap` ELFs (`0 B` `StaMacCore` shift, `0` floor violations).

---

## Stage S4 — Annex-J Vectors, Audit Closure, & Sibling Repository Sync (Parallel Helium Workers)

### Task 12: Pin `esp32-cam-wpa2` to IEEE 802.11-2016 Annex J Vectors & Audit CCMP AAD/IV Helpers (`helium-wpa2-annexj`)

**Execution Bounds:** `<= 15` tool steps, `<= 120s`, `2` files, `workspace: "share"`. (May run in parallel during Wave A, but **merge onto `master` only after Task 10C passes** so Attempt 4 remains unconfounded. Closes `2026-11-25` Handoff Plan Findings `A6` & `A7`.)

**Files:**
- Modify: `crates/esp32-cam-wpa2/src/kdf.rs`
- Modify: `crates/esp32-cam-wpa2/src/crypto/ccm.rs`

**Interfaces:**
- Consumes in `crates/esp32-cam-wpa2/src/kdf.rs`:
  - `pub fn pbkdf2_hmac_sha1(passphrase: &[u8], ssid: &[u8], iterations: u32, out: &mut [u8]) -> Result<(), KdfError>`
  - `pub fn sha1_prf(key: &[u8], label: &[u8], data: &[u8], buf: &mut [u8]) -> Result<(), KdfError>`
  - `pub fn sha256_prf(key: &[u8], label: &[u8], data: &[u8], buf: &mut [u8]) -> Result<(), KdfError>`
- Consumes in `crates/esp32-cam-wpa2/src/crypto/ccm.rs`: `parse_hdr_meta`, `build_aad_from_meta`, `build_aad_and_nonce_from_meta`, `ccmp_aad_nonce(...) -> Result<([u8; 30], usize, [u8; 13]), CcmError>`, `ccmp_build_aad(...) -> Result<usize, CcmpMpduError>`, `ccmp_build_nonce(ta: &[u8; 6], pn: u64, priority: u8) -> [u8; 13]`, `ccmp_encrypt_mpdu`, `ccmp_decrypt_mpdu`, `ccmp_decrypt_frame`.
- **Hard Layout & Miri Invariants:**
  - Do **NOT** touch `Aes128Key2x::encrypt_rounds` in `aes.rs` or alter `ccm_ae_*` inline attributes (`klipper-cam-fw` Zone 5 `mod 32 == 8` pin).
  - Pass literal `4096` (NOT `WPA2_PBKDF2_ITERS`, which is `2` under `cfg(miri)`) in `test_pbkdf2_ieee_80211_annex_j4_1_vectors`, and annotate that `4096`-round test with `#[cfg_attr(miri, ignore)]` so `cargo +nightly miri test` does not time out interpreting `4,096` SHA-1 iterations (`test_prf_ptk_ieee_80211_annex_j_vectors` and `test_ccmp_mpdu_ieee_80211_annex_j6_vector` MUST run under Miri).

- [ ] **Step 1: Add published IEEE 802.11-2016 Annex J standard vectors (`TDD`)**

1. In `crates/esp32-cam-wpa2/src/kdf.rs`, add `test_pbkdf2_ieee_80211_annex_j4_1_vectors` (`#[cfg_attr(miri, ignore)]`, `iterations = 4096`) and `test_prf_ptk_ieee_80211_annex_j_vectors` using exact published IEEE 802.11-2016 Annex J values (never self-generated).
2. In `crates/esp32-cam-wpa2/src/crypto/ccm.rs`, add `test_ccmp_mpdu_ieee_80211_annex_j6_vector` verifying byte-for-byte MAC header, 8-byte CCMP IV, encrypted payload, and 8-byte MIC across `ccmp_encrypt_mpdu`, `ccmp_decrypt_mpdu`, and `ccmp_decrypt_frame`.

- [ ] **Step 2: Confirm single canonical CCMP AAD/Nonce/IV path (`A7`)**

Audit `ccmp_aad_nonce`, `build_ccmp_frame_aad_nonce`, `ccmp_build_aad`, `ccmp_encrypt_mpdu_parts_with_key`, and `ccmp_decrypt_mpdu` in `ccm.rs` to verify all route through `parse_hdr_meta` + `build_aad_from_meta` + `ccmp_build_nonce` with zero duplicate FC/SC/QoS bitmasking; consolidate any residual duplicate helper if found.

- [ ] **Step 3: Run `esp32-cam-wpa2` host tests, `wpa2_baseline_perf`, Clippy, and Miri**

```bash
CARGO_TARGET_DIR=/tmp/esp32-helium-wpa2 cargo clippy -p esp32-cam-wpa2 --all-targets --locked -- -D warnings && \
CARGO_TARGET_DIR=/tmp/esp32-helium-wpa2 cargo test -p esp32-cam-wpa2 --locked && \
CARGO_TARGET_DIR=/tmp/esp32-helium-wpa2 cargo test --release --locked -p esp32-cam-wpa2 --test wpa2_baseline_perf -- --nocapture && \
CARGO_TARGET_DIR=/tmp/esp32-helium-wpa2 cargo +nightly miri test --locked -p esp32-cam-wpa2 && \
rm -rf /tmp/esp32-helium-wpa2
```
Expected: PASS (`0` warnings, `0` UB, completes in `< 90s`).

---

### Task 13 (`13A–13E` `[COMPLETED]`) + Task 13F: Selected Low-Severity Hardening & Online Fuzz Check (`helium-low-fuzz`)

- [x] **Step 1 (`13A–13E` Whole-Repo Audit & `12/12` Medium Repairs — DONE)**: All 5 audit streams, `12/12` Medium fixes, and `4` `fuzz/fuzz_targets/*.rs` targets landed and verified offline (`rustfmt --check`, `rustc -D warnings`).

- [ ] **Step 2 (`Task 13F` — `helium-low-fuzz`, `<= 12` steps, `<= 120s`, `3` files, `workspace: "share"`, post-`Task 10C`)**

1. Apply TDD tests + minimal zero-layout-drift guards across 3 files, then verify `xtask elf-audit --assert-floor-bounds` stays at `0` violations:
   - `crates/esp32-cam-wifi-mac/src/ap_fsm.rs`: explicit `len >= 2` IE header bounds guard before TLV slice indexing.
   - `crates/klipper-cam-fw/src/captive_net.rs:486,506-509`: reject malformed DNS queries with `qdcount != 1` (`if qdcount != 1 { return None; }`, per RFC 9619 so `out[4..6] = 1` at line `535` never mismatches request `QDCOUNT`; update `captive_net.rs` doc/tests accordingly).
   - `crates/esp32-cam-hal/src/driver.rs`: add unit test pinning bounded JPEG EOI (`0xFF, 0xD9`) scan behavior via `find_jpeg_eoi_with_fallback`.
2. If online crates.io access provides `libfuzzer-sys`, run `cargo +nightly fuzz check --manifest-path fuzz/Cargo.toml` and clean `fuzz/target` (`Invariant 13`).

---

### Task 14: Synchronize Connected Sibling Repositories & Close Audit Docs (`helium-sync-wifi`, `helium-sync-cam`, `helium-sync-boot`, `helium-docs-hygiene`)

**Execution Bounds:** 3 parallel sibling-sync Helium workers + 1 sequential doc/hygiene Helium worker (`<= 15` steps, `<= 120s` each, running **only after** `esp32-camera` `master` passes Stage `S3` `PARETO_BETTER_VERIFIED`).

- [ ] **Step 1 (`Task 14A` — `helium-sync-wifi`)**: Sync `esp32-cam-wifi-mac`, `esp32-cam-wpa2`, `esp32-cam-eap`, `esp32-cam-wifi-mesh`, `esp32-cam-rf-clock`, `esp-wifi-sys-esp32-seam`, and `esp-wifi-sys-esp32s3-seam` into `/home/console-admin/Github/esp32-wifi-mac-rs` (`HEAD 8fde4ab`) and run `cargo fmt --all -- --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked`.
- [ ] **Step 2 (`Task 14B` — `helium-sync-cam`)**: Sync `esp32-cam-{types,sccb,sensors,conversions,ll,hal}` and `fuzz/` into `/home/console-admin/Github/esp32-camera-rs` (`HEAD 28254b6`) and run `fmt` + `clippy -D warnings` + `test`.
- [ ] **Step 3 (`Task 14C` — `helium-sync-boot`)**: Sync `esp32-cam-bootloader` and `xtask` bootloader/audit modules into `/home/console-admin/Github/esp32-rust-bootloader` (`HEAD 3cd898d`) and run `fmt` + `clippy -D warnings` + `test`.
- [ ] **Step 4 (`Task 14D` — `helium-docs-hygiene`)**: Update `CLAUDE.md` ("Where work stands") and `wave13_code_audit.md` with certified Wave 13 Attempt 4 metrics; remove `/tmp/attempt3.map` and stale `/tmp/cand_wave13_*` / `/tmp/ci_wave13_*` scratch files (`Invariant 13`, keeping `/tmp/base_wave11_811220d.{bin,elf}` if Stage `S5` follows immediately); report `git status --short` across all 4 repos and **await explicit user instruction before any commit or push**.

---

## Stage S5 — Phase 3D Pure-Rust 2.4 GHz PHY & Phase 3E Zero-Blob Cutover

> **Hard Entry Gates (`CLAUDE.md:8` & `safety-critical-rust.md` `R8-9`/`D-1`):**
> 1. Do **NOT** begin Stage `S5` until Stage `S3` is certified on live silicon (`PARETO_BETTER_VERIFIED`, `exit 0`, `0` reboots, `0` HW errors).
> 2. Before `helium-phy-link` adds the transitional `pure-rust-phy` Cargo feature (`R8-9`) and `#[cfg(feature = "pure-rust-phy")]` gates (`R8-8`) for Phase 3D A/B testing, the Coordinator MUST obtain user approval via `ask_question` (`D-1..D-4`); Phase 3E (`Task 16`) removes that transitional feature again.

### Task 15: Phase 3D — Reconstruct `libphy.a` (`254` Linked Symbols) in `crates/esp32-cam-wifi-phy` (`helium-rea-phy` + `helium-phy-{bb,i2c,cal,txpwr,link}`)

**Swarm Decomposition (`<= 4` files, `<= 15` steps, `<= 120s` per worker):**
- `helium-rea-phy` (`workspace: "share"`): REA-extract `libphy.a` (`39,763 B` linked code across `phy.o`, `phy_chip_v7.o`, `phy_chip_v7_cal.o`, `phy_chip_v7_ana.o`) into `.agents/rea_evidence/phase3d_wifi_phy_obligations.json` and register every new `const *_REG` address in `crates/xtask/src/verify_invariants.rs` (`AUTHORITATIVE_MMIO_REGISTERS`, `Invariant 72`) + scaffold `crates/esp32-cam-wifi-phy/src/{lib.rs,regs.rs}`.
- `helium-phy-bb` (`workspace: "share"`, `2` files): Implement `crates/esp32-cam-wifi-phy/src/bb_init.rs` (`bb_init`, `bb_reg_init`, `analog_gain_init`) + unit/Miri tests.
- `helium-phy-i2c` (`workspace: "share"`, `2` files): Implement `crates/esp32-cam-wifi-phy/src/rf_i2c.rs` (internal RF I2C bus transactions & channel `1..14` synth) + unit/Miri tests.
- `helium-phy-cal` (`workspace: "share"`, `2` files): Implement `crates/esp32-cam-wifi-phy/src/cal.rs` (`register_chipv7_phy`, RAM-only I/Q & DC calibration, **zero boot-time flash reads/writes per `Invariant 70.4`**) + unit/Miri tests.
- `helium-phy-txpwr` (`workspace: "share"`, `2` files): Implement `crates/esp32-cam-wifi-phy/src/tx_pwr.rs` (`ram_rfcal_pwrctrl`, temperature compensation, strict EIRP clamping to `esp32-cam-rf-clock::regulatory`) + unit/Miri tests.
- `helium-phy-link` (`workspace: "share"`, `4` files): Wire user-approved transitional `pure-rust-phy` feature across `Cargo.toml`, `crates/esp-wifi-sys-esp32-seam/Cargo.toml`, `crates/klipper-cam-fw/Cargo.toml`, and `crates/klipper-cam-fw/build.rs` (keeping `!pure-rust-phy` `EXCLUDE_FILE(*libphy*)` and `bb_init`/`register_chipv7_phy`/`ram_rfcal_pwrctrl` `ASSERT`s verbatim while placing `esp32_cam_wifi_phy` in Zone 6 under `pure-rust-phy` with `0 B` drift on `StaMacCore` `0x40155930`/`0x4015da28` and `Aes128Key2x::encrypt_rounds` `mod 32 == 8`).

- [ ] **Step 1: Run `helium-rea-phy` sequential REA obligation & `Invariant 72` MMIO registration**
- [ ] **Step 2: Run 4 parallel module workers (`helium-phy-{bb,i2c,cal,txpwr}`), integrate via `helium-phy-link`, and verify host + Miri + dual-Xtensa `elf-audit`**
- [ ] **Step 3: Single-Variable Silicon A/B Certification (`libphy.a` vs `pure-rust-phy`)**

Under Coordinator quiet-host check (`lms-rs` idle) + terminal `### Proposal Summary` (`Mode: Live Write`) + `ask_question` approval:
1. Run `cargo --locked xtask certify-silicon --pairs 3 --trailing-a` comparing `libphy.a` (`A`) vs `pure-rust-phy` (`B`) against `docs/benchmarks/wifi_performance_floor_silicon.json`.
2. Verify `exit 0` via `helium-pareto-verifier` (`xtask pareto-check`), plus `30`-minute thermal soak and `10/10` passive-USB (`DTR=0, RTS=0`) `0V -> 5V` cold-POR boots.

---

### Task 16: Phase 3E — Retire C-Blob Seams, Drop `--allow-phase1`, & Final Hardware Sign-Off (`helium-seam-purge-a`, `helium-seam-purge-b`, `helium-seam-purge-c`, `helium-pure-gates`)

**Swarm Decomposition (`<= 4` files, `<= 15` steps, `<= 150s` per worker):**
- `helium-seam-purge-a` (`workspace: "share"`, `4` targets): Delete `crates/esp-wifi-sys-esp32-seam/` and `crates/esp-wifi-sys-esp32s3-seam/`; update `crates/esp32-cam-wifi-mac/Cargo.toml:21,26,27,40` and `crates/esp32-cam-wifi-mac/src/phy_bridge.rs:775` to route ESP32 and ESP32-S3 PHY trait/stub bindings directly through `esp32-cam-wifi-phy` and `esp32-cam-rf-clock`; remove unused `c_compat_fmt` `vsnprintf` shim in `crates/esp32-cam-rf-clock` once `0` FFI callers remain.
- `helium-seam-purge-b` (`workspace: "share"`, `4` files): Update workspace `Cargo.toml` (remove seam members & `[patch.crates-io]`), `Cargo.lock`, `crates/klipper-cam-fw/Cargo.toml` (promote `esp32-cam-wifi-phy` to unconditional default and remove transitional `pure-rust-phy` feature), and `crates/klipper-cam-fw/build.rs`.
- `helium-seam-purge-c` (`workspace: "share"`, `3` files): Update `.github/workflows/rust.yml` (delete `.crate` tarball staging & `--allow-phase1`), `crates/xtask/src/pure_rust_audit.rs`, and `CLAUDE.md` (`16 -> 15` crates).
- `helium-pure-gates` (`workspace: "inherit"`, `0` edits): Run strict zero-blob verification suite and 14-shard Miri audit.

- [ ] **Step 1: Execute `helium-seam-purge-a`, `helium-seam-purge-b`, and `helium-seam-purge-c` and integrate onto `master`**
- [ ] **Step 2: Run Full Strict Zero-Blob & 14-Shard Miri CI Verification Suite (`helium-pure-gates`)**

```bash
export PATH="/home/console-admin/.rustup/toolchains/esp/xtensa-esp-elf/esp-16.2.0_20260914/xtensa-esp-elf/bin:$PATH"
cargo fmt --all -- --check && \
cargo clippy --workspace --all-targets --locked -- -D warnings && \
cargo test --workspace --locked && \
cargo deny check && \
cargo --locked xtask build-bootloader && \
cargo --locked xtask verify-invariants && \
cargo --locked xtask verify-pure-rust
```
Verify `xtensa-esp32-elf-readelf -p .comment` on both `esp32-cam-bootloader` and `klipper-cam-fw` ELFs contains **`0` `GCC:` C compiler strings**, and run all 14 Miri shards (`0` UB).

- [ ] **Step 3: Final Physical Hardware & Live OTA Rollback Sign-Off (Human-Gated)**

Under Coordinator terminal `### Proposal Summary` (`Mode: Live Write`) + `ask_question` approval:
1. Flash pure-Rust bootloader (`0x1000`), `partitions_rust_ota.csv` (`0x8000`), `otadata` (`0xE000`), and `klipper-cam-fw` (`0x20000`) over `/dev/serial/by-id/usb-1a86_USB_Serial-if00-port0`.
2. Verify `10/10` passive-USB (`DTR=0, RTS=0`) `0V -> 5V` cold-POR boots, live `ota_0 -> ota_1 -> ota_0` HTTP OTA update + rollback, and paired `A -> B -> A` Pareto pass (`exit 0`) against `docs/benchmarks/wifi_performance_floor_silicon.json`.
3. After explicit user-approved commit & push to `master` (and sibling repos), confirm `Rust CI` (`host`, 14 `miri` jobs, `xtensa`, `invariants`) is 100% green and `gh api repos/Mr-Molina/esp32-camera/languages` reports `100.00% Rust`.
