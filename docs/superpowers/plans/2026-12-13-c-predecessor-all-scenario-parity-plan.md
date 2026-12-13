# C-Predecessor All-Scenario Feature Parity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close every functional gap between this pure-Rust `esp32-camera` workspace (`c930450`) and its C predecessor (`ad60e5a` plus `upstream/master` `823cf9d`) across all 18 sensors, codecs, HAL lifecycle APIs, multi-SoC hardware backends, Klipper firmware scenarios, and test suites. This plan excludes the separate `esp32-rust-bootloader` and `esp32-wifi-mac-rs` projects.

**Architecture:** Divide the work into six independent, shippable workstreams (18 TDD tasks) across the eight in-scope crates (`esp32-cam-types`, `esp32-cam-sccb`, `esp32-cam-sensors`, `esp32-cam-conversions`, `esp32-cam-ll`, `esp32-cam-hal`, `klipper-cam-fw`, `xtask`) plus `fuzz/` and CI. Each workstream ends in a green host, Miri, Xtensa, and invariant-gate state so an engineer can ship one workstream per PR or run all six in order. Hardware-unsafe MMIO stays confined to feature-gated modules in `esp32-cam-ll` and `klipper-cam-fw`, while types, SCCB, sensors, conversions, and HAL keep `#![forbid(unsafe_code)]`.

**Tech Stack:** Rust `1.99.1` (`rust-toolchain.toml`), `#![no_std]` bare-metal Xtensa (`+esp`) and RISC-V (`riscv32imac`/`riscv32imafc` for `ESP32-S31`), `embedded-hal 1.0`, `smoltcp 0.12`, `proptest`, `trybuild`, `cargo +nightly miri`, `libfuzzer-sys`, `cargo-deny`, `cargo xtask`.

**Spec:** [feature_parity_analysis.md](file:///home/console-admin/.gemini/antigravity/brain/3938ca92-a0da-4de9-b68e-76afd4ab901d/feature_parity_analysis.md), C predecessor commit `ad60e5a`, and upstream C delta `upstream/master` (`823cf9d`: PRs #868, #870, #871, #872, #873).

---

## Global Constraints

1. **Strict Sibling-Project Exclusions (Do Not Touch)**:
   - Excluded (`esp32-rust-bootloader` project): `crates/esp32-cam-bootloader/**`.
   - Excluded (`esp32-wifi-mac-rs` project): `crates/esp32-cam-wifi-mac/**`, `crates/esp32-cam-wpa2/**`, `crates/esp32-cam-rf-clock/**`, `crates/esp-wifi-sys-esp32-seam/**`.
   - No task in this plan edits files inside those five excluded crates or changes Wi-Fi MAC / PHY / bootloader behavior.
2. **Pure-Rust Invariant**: Never add `.c`, `.cpp`, `.h`, `.S`, `.py`, or `.sh` files outside `.git/`, `target/`, and `.agents/`. `cargo xtask verify-pure-rust --allow-phase1` must exit `0` after every task. Because of this invariant, C/C++ build wrappers (`idf_component.yml`, `CMakeLists.txt`, `Kconfig`, `library.json`, `ota_intermediary_arduino`) stay out of this repository and map to pure-Rust Cargo features, `crates.io` metadata, and `klipper-cam-fw --features ota-only`.
3. **Safety & Lint Policy**:
   - Preserve `#![forbid(unsafe_code)]` on `esp32-cam-types`, `esp32-cam-sccb`, `esp32-cam-sensors`, `esp32-cam-conversions`, `esp32-cam-hal`, and `esp32-cam-ll/src/{xclk.rs,dma_filter.rs}`.
   - Zero `unwrap()` or `expect()` in non-test code; every `unsafe` block carries `// JUSTIFICATION:` and `// SAFETY:` comments.
   - Align every DMA buffer and descriptor fixture to at least 4 bytes (`#[repr(C, align(4))]`; 8 bytes for `ESP32-S31` AXI GDMA; 64 bytes for `ESP32-S2` PSRAM DMA).
   - Freeze workspace `[profile.release]` flags (`opt-level`, `lto`, `codegen-units`) in root `Cargo.toml` (Invariant 68).
4. **Hardware & Register Provenance (Invariants 66, 69–72)**:
   - Never type raw MMIO addresses or bit shifts from memory. Check every new `ESP32-S2`, `ESP32-S3`, and `ESP32-S31` `const *_REG` against authoritative Espressif `esp-idf` `soc/*_reg.h` headers and register each constant in `AUTHORITATIVE_MMIO_REGISTERS` inside `crates/xtask/src/verify_invariants.rs` before any live MMIO edit (Task 11).
   - Preserve `GPIO 4` input-only safety on `ESP32-WROVER-DEV` (Invariant 71) and zero boot-time flash writes before network init (Invariant 70).
   - Never flash, OTA-deploy, or touch serial ports or LAN devices without explicit user approval.
5. **Mandatory Verification Gates (Run Before Every Workstream Completion)**:
   - `cargo fmt --all -- --check`
   - `cargo clippy --workspace --all-targets --locked -- -D warnings`
   - `cargo test --workspace --locked`
   - `cargo deny check`
   - `cargo xtask verify-invariants --allow-missing-bootloader`
   - `cargo xtask verify-pure-rust --allow-phase1`
   - `cargo +nightly miri test -p esp32-cam-ll -p esp32-cam-conversions -p esp32-cam-types`
   - Xtensa gate (for `klipper-cam-fw`, `esp32-cam-ll`, `esp32-cam-hal`, `esp32-cam-sensors`): `cargo +esp clippy --target xtensa-esp32-none-elf -Zbuild-std=core,alloc --workspace --release -- -D warnings`, `cargo +esp build --target xtensa-esp32-none-elf -Zbuild-std=core,alloc -p klipper-cam-fw --release`, and `espflash save-image` `<= 0x1B0000` bytes.
   - Commit changes only when the user explicitly requests a commit.

---

## Review Focus

Five high-risk failure modes that the C baseline implies and that dedicated task tests must pin:

1. **OV3640 AEC Metering Clobber on JPEG/PLL Calls**: Upstream C PR #870 repaired non-JPEG clocks (`0x300E..0x3010`) but left JPEG `set_framesize()` and `set_pll()` with writes to `0x303A..0x303D` (OV3640's AEC metering window). **Pinned in Task 1**: assert zero writes to `0x303A..0x303D`, `0x3800..0x3824`, and `0x460C` across JPEG, RGB565, `set_res_raw`, and `set_pll`.
2. **NT99141 Foreign OV5640 Register Corruption**: C `nt99141.c` `set_res_raw` wrote non-existent OV5640 `0x3800..0x3810` registers. **Pinned in Task 2**: keep `Nt99141::set_res_raw` at `Err(CameraError::NotSupported)` with zero SCCB transactions until an authoritative Novatek NT99141 datasheet exists.
3. **Odd-Width `YUV422` Short Buffer & Truncation Panics**: Odd `width` (`(width & 1) == 1`) with a 2-byte `[y0, u]` row tail risks off-by-one slice bounds or `u16` overflow when `src.len() == width * height * 2 - 1`. **Pinned in Task 7**: test exact boundary lengths (`expected - 1`, `expected`), `width = 1`, `width = 3`, and `width = 227` under Miri and `proptest`.
4. **Scaled JPEG Decode Dimension Rounding & Output Buffer Bounds**: Odd-dimension JPEGs (`227x149`) decoded at `1/2`, `1/4`, or `1/8` scale can miscalculate edge MCU bounds or write past `dst.len()`. **Pinned in Task 6**: assert exact `div_ceil(1 << shift)` dimensions and `CameraError::BufferTooSmall` on `required - 1` bytes for `227x149`, `320x240`, and `480x320` at all four scale factors.
5. **ESP32-S3/S31 Stale `CAM_CLK` Collapse & Invariant 72 Register Drift**: A live `CAM_CLK` route after `deinit` keeps the sensor active and collapses Wi-Fi (upstream #869/#873), and wrong `ESP32-S2`/`S3`/`S31` GPIO matrix indices corrupt DMA frames (`esp32s2_i2s.rs:24-31`). **Pinned in Tasks 11–14**: `verify-invariants` checks every new MMIO constant against pinned SDK headers, and deinit tests assert `cam_clk_sel == 0`, `cam_update == 1`, and GPIO detach low.

---

## Scope & Decomposition Map

This plan splits cleanly into **six independent workstreams** (you can run them as one sequence or as six separate subsystem plans):

| Workstream | Tasks | Crates Touched | Independent Deliverable |
| :--- | :--- | :--- | :--- |
| **A. Sensors & Autofocus** | Tasks 1–3 | `esp32-cam-types`, `esp32-cam-sensors`, `esp32-cam-hal` | 18/18 functional sensors (`OV3640` unlocked, `GC` window mode), 40/40 `sensor_t` trait parity, and 7-API `CameraDriver` autofocus. |
| **B. Image Conversions & Codecs** | Tasks 4–7 | `esp32-cam-conversions`, `fuzz/` | Complete `img_converters.h` parity (callbacks, `RGB565`->JPEG, BGR option, 1/2/4/8x JPEG decode, odd-width YUV422, `480x320` fixture). |
| **C. HAL Lifecycle, NVS & ESP32 DMA** | Tasks 8–10 | `esp32-cam-hal`, `esp32-cam-ll` | 26-field settings persistence trait, `reconfigure`, `set_psram_mode`, `take_timeout`, OV3660 EOI fallback (#871), live ESP32 `CameraDriver::start_streaming`, optional `alloc` pool. |
| **D. Multi-SoC Live Hardware** | Tasks 11–14 | `esp32-cam-ll`, `esp32-cam-hal`, `xtask` | Invariant 72 SDK audit + live MMIO for `ESP32-S2`, `ESP32-S3` (#868/#873), `ESP32-S31` (#872), real `XclkHardware`, and `CacheSync`. |
| **E. Firmware Scenarios & Examples** | Tasks 15–16 | `klipper-cam-fw`, `esp32-cam-hal` | Flash-persisted `/control` settings in `KCFG`, legacy Port 80 stream redirect, `--features ota-only` recovery build, standalone `take_picture` example. |
| **F. Test Suite, CI & Docs** | Tasks 17–18 | `esp32-cam-hal`, `.github/workflows/`, `Cargo.toml`, `README.md` | All 10 `test/test_camera.c` parity tests (incl. shared I2C), multi-SoC CI matrix, crate metadata, updated `README.md`. |

### File Map (Create / Modify)

- **Modify**:
  - `crates/esp32-cam-types/src/{lib.rs,control.rs}` (`AfMode`, `AfConfig`, `AfStatus`)
  - `crates/esp32-cam-hal/src/board_pins.rs` (`TargetChip::Esp32S31`)
  - `crates/esp32-cam-sensors/Cargo.toml` (drop `ov3640 -> ov3660` coupling; add `gc-windowing-default`)
  - `crates/esp32-cam-sensors/src/{traits.rs,ov5640.rs,ov3640.rs,gc0308.rs,gc2145.rs,nt99141.rs,sc101iot.rs}`
  - `crates/esp32-cam-sensors/tests/wp23_sensor_conformance.rs`
  - `crates/esp32-cam-conversions/src/{lib.rs,bmp.rs,jpeg_codec.rs,yuv.rs}`
  - `crates/esp32-cam-conversions/tests/conv22_fixture_and_proptest.rs`
  - `crates/esp32-cam-ll/Cargo.toml`, `crates/esp32-cam-ll/src/{lib.rs,xclk.rs,dma_drain.rs,esp32_i2s.rs,esp32s2_i2s.rs,esp32s3_lcd_cam.rs}`
  - `crates/esp32-cam-hal/Cargo.toml`, `crates/esp32-cam-hal/src/{lib.rs,driver.rs,frame_pool.rs}`
  - `crates/klipper-cam-fw/Cargo.toml`, `crates/klipper-cam-fw/src/{prov_store.rs,http.rs,main.rs}`
  - `crates/xtask/src/verify_invariants.rs`
  - `fuzz/Cargo.toml`, `.github/workflows/rust.yml`, `README.md`
- **Create**:
  - `crates/esp32-cam-conversions/tests/fixtures/esp32_cam_test_outside_480x320.jpg` (binary copy from `ad60e5a:test/pictures/test_outside.jpeg`)
  - `fuzz/fuzz_targets/decode_jpeg_scaled.rs`, `fuzz/fuzz_targets/encode_frame_to_jpeg_cb.rs`
  - `crates/esp32-cam-hal/src/settings_store.rs` (32-byte `SavedCameraSettings` codec, `CameraSettingsStore`, `InMemorySettingsStore`)
  - `crates/esp32-cam-hal/src/dynamic_pool.rs` (`#[cfg(feature = "alloc")]` `DynamicFramePool`)
  - `crates/esp32-cam-hal/examples/take_picture.rs`
  - `crates/esp32-cam-hal/tests/c_parity_suite.rs`
  - `crates/esp32-cam-ll/src/esp32s31_lcd_cam.rs`
  - `crates/esp32-cam-ll/src/cache.rs` (`CacheSync` trait + target impls)
  - `crates/esp32-cam-ll/src/backend.rs` (`CameraLlBackend` trait)

---

## Workstream A: Sensor & Autofocus Parity

### Task 1: Unlock `OV3640` Sizing, Format, Quality, `set_res_raw`, and Real Clock Control

**Files:**
- Modify: `crates/esp32-cam-sensors/src/ov3640.rs:1-35, 100-240, 845-1129`
- Modify: `crates/esp32-cam-sensors/Cargo.toml:25-30`
- Test: `crates/esp32-cam-sensors/tests/wp23_sensor_conformance.rs:143-173, 587`

**Interfaces:**
- Consumes: `SccbBus::{read_reg16, write_reg16, write_reg16_mask}` (`esp32-cam-sccb`), `RatioSettings` (`esp32-cam-types`)
- Produces: Complete `CameraSensor<B>` for `Ov3640` with working `set_pixformat`, `set_framesize`, `set_quality`, `set_res_raw`, and `set_pll`, independent of Cargo feature `ov3660`.

- [ ] **Step 1: Write failing conformance tests for `Ov3640` real-register windowing and clock safety**

Replace `test_sens04_ov3640_window_format_setters_refuse` in `crates/esp32-cam-sensors/tests/wp23_sensor_conformance.rs` with three tests:
- `test_ov3640_pr870_window_chain_96x96_and_qvga`: preset `0x3020..0x3027` to `(0, 0, 2072, 1548)` on `MockSccbBus`, call `set_pixformat(Rgb565)` and `set_framesize(Size96x96)`, assert `0x3012 == 0x00`, `0x3302 & 0x20 == 0x20`, `0x3088..0x3089 == 96`, `0x308A..0x308B == 96`, `0x3362..0x3364` encodes `(104, 100)`, and `0x300E..0x3010 == (0x32, 0x21, 0x20)`.
- `test_ov3640_never_writes_ov3660_aec_or_missing_regs`: call `set_pixformat(Jpeg)`, `set_framesize(Qvga)`, `set_quality(12)`, `set_res_raw(...)`, and `set_pll(...)`; inspect `bus.transactions()` and assert zero writes to `0x303A..=0x303D`, `0x3800..=0x3824`, and `0x460C`.
- `test_ov3640_rejects_framesize_above_qxga`: assert `set_framesize(Size5Mp)` returns `Err(CameraError::FailedToSetFrameSize)`.

- [ ] **Step 2: Run the new tests to make sure they fail**

Run: `cargo test -p esp32-cam-sensors --test wp23_sensor_conformance test_ov3640 --locked`
Expected: FAIL because `Ov3640` currently returns `Err(CameraError::NotSupported)`.

- [ ] **Step 3: Add OV3640 native register constants, local tables, and all five setters in `crates/esp32-cam-sensors/src/ov3640.rs`**

Pin these exact constants from `upstream/master:sensors/private_include/ov3640_regs.h` (lines 177–217, 275):
- Crop window: `OV3640_WIN_HS = 0x3020`, `OV3640_WIN_VS = 0x3022`, `OV3640_WIN_HW = 0x3024`, `OV3640_WIN_VH = 0x3026`, `OV3640_ARRAY_W = 2072`, `OV3640_ARRAY_H = 1548`.
- Zoom & ISP output: `OV3640_DSP_CTRL_2 = 0x3302`, `OV3640_SCALE_EN = 0x20`, `OV3640_SIZE_IN_MISC = 0x335F`, `OV3640_HSIZE_IN_L = 0x3360`, `OV3640_VSIZE_IN_L = 0x3361`, `OV3640_SIZE_OUT_MISC = 0x3362`, `OV3640_HSIZE_OUT_L = 0x3363`, `OV3640_VSIZE_OUT_L = 0x3364`, `OV3640_ISP_XOUT_H = 0x3088`, `OV3640_ISP_XOUT_L = 0x3089`, `OV3640_ISP_YOUT_H = 0x308A`, `OV3640_ISP_YOUT_L = 0x308B`.
- Clock & format: `OV3640_PLL_1 = 0x300E`, `OV3640_PLL_2 = 0x300F`, `OV3640_PLL_3 = 0x3010`, `OV3640_FMT_CTRL = 0x3012`, `OV3640_COMPRESSION_CTRL07 = 0x4407`.
- Copy `RATIO_TABLE` and `SENSOR_FMT_*` into `ov3640.rs` and change `ov3640 = []` in `crates/esp32-cam-sensors/Cargo.toml`.
- Add private `set_window(&mut self, bus: &mut B, aspect_w: u16, aspect_h: u16, out_w: u16, out_h: u16) -> Result<(), CameraError>` with the exact PR #870 aspect-ratio crop, `scale_w = out_w + 8` / `scale_h = out_h + 4` clamp (`< crop`), and register sequence.
- Wire `set_pixformat` (`Yuv422`, `Grayscale`, `Rgb565`, `Rgb888`, `Jpeg`, `Raw`), `set_framesize` (reject `> FrameSize::Qxga`, program `0x3012 = 0x00`, `set_window`, `set_image_options`, and real `0x300E..0x3010` clock registers for both JPEG and non-JPEG — never `0x303A..0x303D`), `set_quality` (`0x4407`, `quality.clamp(4, 63)`), `set_res_raw` (program native `0x3020..0x3027`, `0x335F..0x3364`, `0x3088..0x308B`), and `set_pll` (map dividers to `0x300E..0x3010` with bounds checks).

- [ ] **Step 4: Run tests and standalone feature check**

Run:
```bash
cargo test -p esp32-cam-sensors --locked
cargo check -p esp32-cam-sensors --no-default-features --features ov3640 --locked
```
Expected: All tests PASS and `--features ov3640` compiles without `ov3660`.

- [ ] **Step 5: Stage and hold commit until user approves**

---

### Task 2: Add `GC0308` & `GC2145` Window Mode Parity and Pin `NT99141` / `SC101IOT` Contracts

**Files:**
- Modify: `crates/esp32-cam-sensors/Cargo.toml:13-36`
- Modify: `crates/esp32-cam-sensors/src/gc0308.rs:690-760`
- Modify: `crates/esp32-cam-sensors/src/gc2145.rs:990-1060`
- Modify: `crates/esp32-cam-sensors/src/sc101iot.rs:1-25`
- Test: `crates/esp32-cam-sensors/tests/wp23_sensor_conformance.rs`

**Interfaces:**
- Consumes: `SccbBus` (`esp32-cam-sccb`)
- Produces:
  - `pub enum GcWindowMode { Subsample, Windowing }` (re-exported from `esp32_cam_sensors`)
  - `Gc0308::set_window_mode(&mut self, mode: GcWindowMode)` and `Gc0308::window_mode(&self) -> GcWindowMode`
  - `Gc2145::set_window_mode(&mut self, mode: GcWindowMode)` and `Gc2145::window_mode(&self) -> GcWindowMode`
  - Cargo feature `gc-windowing-default = []` (selects `GcWindowMode::Windowing` in `new()`, matching C `CONFIG_GC_SENSOR_WINDOWING_MODE`).

- [ ] **Step 1: Write failing tests for GC windowing mode and NT99141 foreign-register lock**

Add three tests in `crates/esp32-cam-sensors/tests/wp23_sensor_conformance.rs`:
- `test_gc0308_windowing_mode_writes_crop_without_page1_subsample`: set `GcWindowMode::Windowing`, call `set_framesize(Qvga)`, assert page `0x00` writes `SUB_COL_N`, `SUB_ROW_N`, `SUB_COL_N1`, `SUB_ROW_N1`, `ROW_START`, `COL_START`, `WIN_HEIGHT(h+8)`, `WIN_WIDTH(w+8)` and zero page `0x01` subsample register writes.
- `test_gc2145_windowing_mode_omits_subsample_regs`: set `GcWindowMode::Windowing`, call `set_framesize(Vga)`, assert `0xFE = 0x00`, `P0_CROP_ENABLE = 0x01`, `0x09..0x10` (`h+8`, `w+8`), `0x95..0x98` (`h`, `w`), and zero writes to `0x99..=0xA2`.
- `test_nt99141_set_res_raw_refuses_foreign_ov5640_regs`: call `Nt99141::set_res_raw(...)`, assert `Err(CameraError::NotSupported)` and `bus.transaction_count() == 0`.

- [ ] **Step 2: Run tests to make sure they fail**

Run: `cargo test -p esp32-cam-sensors --test wp23_sensor_conformance test_gc --locked`
Expected: FAIL because `GcWindowMode` does not exist yet.

- [ ] **Step 3: Add `GcWindowMode`, Cargo feature `gc-windowing-default`, and `gc0308`/`gc2145` windowing branches**

- Add `GcWindowMode` in `crates/esp32-cam-sensors/src/vendors.rs` and re-export in `lib.rs`.
- Store `window_mode: GcWindowMode` on `Gc0308` and `Gc2145`, defaulting to `Windowing` under `#[cfg(feature = "gc-windowing-default")]` and `Subsample` otherwise.
- Port the exact `#elif CONFIG_GC_SENSOR_WINDOWING_MODE` register writes from `ad60e5a:sensors/gc0308.c:254-272` and `ad60e5a:sensors/gc2145.c:270-293`.
- Document in `crates/esp32-cam-sensors/src/sc101iot.rs` doc header that C's `CONFIG_SC101IOT_VGA_25FPS_ENABLED` had an empty register array in `ad60e5a:sensors/private_include/sc101iot_settings.h:49-257`, so `720p/15fps` is the sole functional table.

- [ ] **Step 4: Run tests with both default and `gc-windowing-default` features**

Run:
```bash
cargo test -p esp32-cam-sensors --locked
cargo test -p esp32-cam-sensors --features gc-windowing-default --locked
```
Expected: PASS in both configurations.

- [ ] **Step 5: Stage and hold commit until user approves**

---

### Task 3: Promote AF Types to `esp32-cam-types`, Complete 40/40 `CameraSensor` AF Methods, and Wire 7-API Autofocus on `CameraDriver`

**Files:**
- Modify: `crates/esp32-cam-types/src/control.rs` & `lib.rs` (add `AfMode`, `AfConfig`, `AfStatus`)
- Modify: `crates/esp32-cam-sensors/src/traits.rs:540-560` & `ov5640.rs:1035-1080`
- Modify: `crates/esp32-cam-hal/src/driver.rs:574-635, 1000-1370` (re-export `AfMode`/`AfConfig`/`AfStatus`, add blanket `CameraAutofocus<B>` impl without naming `Ov5640` so `SENS-22` stays intact!)
- Modify: `crates/esp32-cam-hal/src/lib.rs:15-30`
- Test: `crates/esp32-cam-hal/tests/hal09_stub_sensor.rs`

**Interfaces:**
- Consumes: `Ov5640Af` (`ov5640.rs:783-927`), `CameraAutofocus<B>` (`driver.rs:608`)
- Produces:
  - `AfMode`, `AfConfig`, `AfStatus` in `esp32-cam-types` (re-exported by `esp32-cam-sensors` and `esp32-cam-hal`)
  - 6 default `af_*` methods on `esp32_cam_sensors::CameraSensor<B>` (`af_is_supported`, `af_init`, `af_set_mode`, `af_trigger`, `af_get_status`, `af_set_manual_position`, bringing `CameraSensor<B>` to 40/40 `sensor_t` parity), wired on `Ov5640`
  - `pub trait MonotonicClock { fn now_ms(&self) -> u64; fn delay_ms(&mut self, ms: u32); }` (in `esp32-cam-hal`)
  - `#[cfg(feature = "sensors")] impl<B: SccbBus, S: esp32_cam_sensors::CameraSensor<B>> CameraAutofocus<B> for S` (preserves `SENS-22` so `klipper-cam-fw` still compiles only `ov2640`)
  - `CameraDriver` methods (when `Sensor: CameraAutofocus<Sccb>` and `State: Initialized | Streaming`):
    - `af_is_supported(&self) -> bool`
    - `af_init(&mut self, config: AfConfig) -> Result<(), CameraError>`
    - `af_set_mode(&mut self, mode: AfMode) -> Result<(), CameraError>`
    - `af_trigger(&mut self) -> Result<(), CameraError>`
    - `af_get_status(&mut self) -> Result<AfStatus, CameraError>`
    - `af_wait<C: MonotonicClock>(&mut self, timeout_ms: Option<u32>, clock: &mut C) -> Result<AfStatus, CameraError>` (5 ms poll interval, default `2000` ms timeout matching `ad60e5a:driver/esp_camera_af.c:96-149`)
    - `af_set_manual_position(&mut self, position: u16) -> Result<(), CameraError>`

- [ ] **Step 1: Write failing tests for `Ov5640` blanket `CameraAutofocus` bridge and `CameraDriver::af_wait` timeout/focus**

Add tests in `crates/esp32-cam-hal/tests/hal09_stub_sensor.rs`:
- `test_ov5640_implements_camera_autofocus_via_driver`: construct `CameraDriver` with `Ov5640` + `MockSccbBus` (preset AF ACK `0x3023 = 0x00` and status `0x3029 = 0x10`), run `af_is_supported() == true`, `af_init(AfConfig::default())`, `af_trigger()`, `af_wait(Some(100), &mut fake_clock)`, assert `AfStatus { focused: true, busy: false, .. }`.
- `test_driver_af_wait_times_out_at_default_2000ms`: stub sensor stays `busy: true`, run `af_wait(None, &mut fake_clock)`, assert `Err(CameraError::Timeout)` and `fake_clock.now_ms() >= 2000` with 5 ms poll ticks.

- [ ] **Step 2: Run tests to make sure they fail**

Run: `cargo test -p esp32-cam-hal --features sensors --locked test_ov5640_implements_camera_autofocus`
Expected: FAIL because `CameraSensor<B>` lacks the 6 AF methods and `CameraDriver` lacks `af_*` methods.

- [ ] **Step 3: Move AF types to `esp32-cam-types`, add 6 AF methods to `CameraSensor<B>` + `Ov5640`, and add blanket `CameraAutofocus` + `CameraDriver::af_*`**

- Map `AfMode::{Auto, Continuous}` -> OV5640 continuous auto (`0`), `AfMode::Single` -> single trigger mode, `AfMode::Manual` -> manual (`1`), matching `ad60e5a:driver/esp_camera_af.c:62-75` and `ov5640.rs:885-905`.
- Store `af_default_timeout_ms: u32` (default `2000`) on `CameraDriver` and update it when `af_init` receives `config.timeout_ms > 0`.
- Enforce bounded polling in `af_wait`: `let poll_ms = 5u32;` loop until `!status.busy` or `clock.now_ms().saturating_sub(start) >= effective_timeout`.

- [ ] **Step 4: Run HAL, sensor, and `klipper-cam-fw` (`ov2640`-only) checks**

Run:
```bash
cargo test -p esp32-cam-types -p esp32-cam-sensors -p esp32-cam-hal --all-features --locked
cargo test -p esp32-cam-hal --no-default-features --locked
cargo check -p klipper-cam-fw --locked
cargo clippy -p esp32-cam-hal --all-targets --all-features --locked -- -D warnings
```
Expected: All PASS with zero warnings, and `klipper-cam-fw` still builds with only `ov2640` enabled (`SENS-22`).

- [ ] **Step 5: Stage and hold commit until user approves**

---

## Workstream B: Image Conversions & Codecs Parity

### Task 4: Add Zero-Allocation Streaming Callback JPEG Encoder (`fmt2jpg_cb` / `frame2jpg_cb` Parity)

**Files:**
- Modify: `crates/esp32-cam-conversions/src/jpeg_codec.rs:440-820, 1130-1430`
- Modify: `crates/esp32-cam-conversions/src/lib.rs:12-31`
- Test: `crates/esp32-cam-conversions/tests/conv22_fixture_and_proptest.rs`

**Interfaces:**
- Consumes: Existing `JpegBitWriter` Huffman/DCT core in `jpeg_codec.rs`
- Produces:
  - `pub trait JpegOutputSink { fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), CameraError>; }`
  - `pub struct SliceSink<'a>` (writes into `&'a mut [u8]`, returns `CameraError::BufferTooSmall` on overflow)
  - `pub fn encode_rgb888_to_jpeg_cb<F: FnMut(&[u8]) -> Result<(), CameraError>>(src: &[u8], width: u16, height: u16, quality: u8, cb: F) -> Result<usize, CameraError>`
  - `pub fn encode_grayscale_to_jpeg_cb<F: FnMut(&[u8]) -> Result<(), CameraError>>(src: &[u8], width: u16, height: u16, quality: u8, cb: F) -> Result<usize, CameraError>`
  - `pub fn encode_yuv422_to_jpeg_cb<F: FnMut(&[u8]) -> Result<(), CameraError>>(src: &[u8], width: u16, height: u16, quality: u8, subsampling: Subsampling, range: YuvRange, cb: F) -> Result<usize, CameraError>`

- [ ] **Step 1: Write failing tests asserting byte-for-byte equivalence between slice and callback JPEG encoders**

Add two tests in `crates/esp32-cam-conversions/tests/conv22_fixture_and_proptest.rs`:
- `test_jpeg_cb_matches_slice_encoder_byte_for_byte`: encode 17x13 RGB888, 17x13 Grayscale, and 16x12 YUV422 frames through both slice and `_cb` APIs; assert identical output bytes and returned byte count.
- `test_jpeg_cb_propagates_callback_error_immediately`: pass a callback that returns `Err(CameraError::BufferTooSmall)` on the 2nd chunk; assert the encoder halts and returns `Err(CameraError::BufferTooSmall)` (C `audit CONV-009` callback parity).

- [ ] **Step 2: Run tests to make sure they fail**

Run: `cargo test -p esp32-cam-conversions --locked test_jpeg_cb`
Expected: FAIL because `_cb` functions do not exist.

- [ ] **Step 3: Parameterize `JpegBitWriter<S: JpegOutputSink>` with a 64-byte stack flush buffer**

- Refactor `JpegBitWriter<'a>` to `JpegBitWriter<S: JpegOutputSink>` keeping a `[u8; 64]` stack staging buffer so callback invocations batch in `<= 64`-byte chunks with zero heap allocation and no regression on slice throughput.
- Keep existing `encode_rgb888_to_jpeg`, `encode_grayscale_to_jpeg`, and `encode_yuv422_to_jpeg*` as thin wrappers over `SliceSink`.

- [ ] **Step 4: Run unit tests and Miri on `esp32-cam-conversions`**

Run:
```bash
cargo test -p esp32-cam-conversions --locked
cargo +nightly miri test -p esp32-cam-conversions
```
Expected: All PASS under host and Miri.

- [ ] **Step 5: Stage and hold commit until user approves**

---

### Task 5: Add `RGB565`->JPEG, `Rgb565Order`, `ColorOrder`, and Unified `encode_frame_to_jpeg` / `frame_to_rgb888` Dispatchers

**Files:**
- Modify: `crates/esp32-cam-conversions/src/yuv.rs:260-310, 465-515`
- Modify: `crates/esp32-cam-conversions/src/bmp.rs:125-325`
- Modify: `crates/esp32-cam-conversions/src/jpeg_codec.rs:1120-1430`
- Modify: `crates/esp32-cam-conversions/src/lib.rs:12-31`
- Test: `crates/esp32-cam-conversions/tests/conv22_fixture_and_proptest.rs`

**Interfaces:**
- Consumes: `JpegOutputSink` (Task 4), `unpack_rgb565_be_full` (`yuv.rs:265`), `validate_jpeg_frame` (`jpeg_scan.rs:142`)
- Produces:
  - `pub enum Rgb565Order { #[default] BigEndian, LittleEndian }`
  - `pub enum ColorOrder { #[default] Rgb, Bgr }`
  - `pub struct JpegEncodeOptions { pub quality: u8, pub subsampling: Subsampling, pub yuv_range: YuvRange, pub rgb565_order: Rgb565Order, pub rgb888_order: ColorOrder }`
  - `pub fn rgb565_to_rgb888(src: &[u8], dst: &mut [u8], width: u16, height: u16, order: Rgb565Order) -> Result<usize, CameraError>`
  - `pub fn grayscale_to_rgb888(src: &[u8], dst: &mut [u8], width: u16, height: u16) -> Result<usize, CameraError>`
  - `pub fn frame_to_rgb888(src: &[u8], dst: &mut [u8], width: u16, height: u16, format: PixelFormat) -> Result<usize, CameraError>` and `frame_to_rgb888_with_options(..., rgb565_order: Rgb565Order, out_order: ColorOrder) -> Result<usize, CameraError>`
  - `pub fn encode_rgb565_to_jpeg[_cb](src: &[u8], ..., width: u16, height: u16, quality: u8, order: Rgb565Order) -> Result<usize, CameraError>`
  - `pub fn encode_frame_to_jpeg(src: &[u8], dst: &mut [u8], width: u16, height: u16, format: PixelFormat, opts: JpegEncodeOptions) -> Result<usize, CameraError>` and `encode_frame_to_jpeg_cb(...)` (includes `PixelFormat::Jpeg` validated passthrough!)
  - `pub fn frame_to_bmp_with_options(src: &[u8], dst: &mut [u8], width: u16, height: u16, format: PixelFormat, rgb565_order: Rgb565Order, rgb888_order: ColorOrder) -> Result<usize, CameraError>`

- [ ] **Step 1: Write failing tests for all 5 pixel formats through unified JPEG and RGB888 dispatchers**

Add tests in `crates/esp32-cam-conversions/tests/conv22_fixture_and_proptest.rs`:
- `test_encode_rgb565_be_and_le_roundtrip`: encode solid red (`0xF800` BE `[0xF8, 0x00]` and LE `[0x00, 0xF8]`) through `encode_rgb565_to_jpeg`, decode back with `decode_jpeg_to_rgb888`, assert R > 230, G < 25, B < 25 in both byte orders.
- `test_encode_frame_to_jpeg_handles_all_five_formats_and_passthrough`: dispatch `Rgb888`, `Rgb565`, `Grayscale`, `Yuv422`, and `Jpeg` (passthrough verifies `SOI`..`EOI` and copies exact payload), and assert `PixelFormat::Raw` returns `Err(CameraError::NotSupported)`.
- `test_frame_to_rgb888_rgb_and_bgr_orders`: dispatch `Rgb565`, `Grayscale`, `Rgb888`, `Yuv422`, `Jpeg` with both `ColorOrder::Rgb` and `ColorOrder::Bgr`; verify channel swap on `ColorOrder::Bgr` matches C `img_converters.h` `fmt2rgb888`.

- [ ] **Step 2: Run tests to make sure they fail**

Run: `cargo test -p esp32-cam-conversions --locked test_encode_rgb565`
Expected: FAIL because the new enums and functions do not exist.

- [ ] **Step 3: Add `Rgb565Order`, `ColorOrder`, `JpegEncodeOptions`, and unified dispatchers**

- Add `unpack_rgb565_le_full` alongside `unpack_rgb565_be_full` in `yuv.rs`, plus `rgb565_to_rgb888` and `grayscale_to_rgb888`.
- Keep all existing public function signatures unchanged (`Rgb` and `BigEndian` defaults) so existing callers suffer zero breakage.
- In `encode_frame_to_jpeg[_cb]` for `PixelFormat::Jpeg`, call `validate_jpeg_frame(src)` (or `extract_jpeg_payload(src)`) before copying bytes to the output sink so malformed JPEG input fails cleanly.

- [ ] **Step 4: Run unit tests, clippy, and Miri**

Run:
```bash
cargo test -p esp32-cam-conversions --locked
cargo clippy -p esp32-cam-conversions --all-targets --locked -- -D warnings
cargo +nightly miri test -p esp32-cam-conversions
```
Expected: All PASS.

- [ ] **Step 5: Stage and hold commit until user approves**

---

### Task 6: Add Scaled Baseline JPEG Decoding (`JPG_SCALE_NONE/2X/4X/8X`), `480x320` Fixture, and Fuzz Targets

**Files:**
- Create: `crates/esp32-cam-conversions/tests/fixtures/esp32_cam_test_outside_480x320.jpg` (extracted via `git show ad60e5a:test/pictures/test_outside.jpeg`)
- Modify: `crates/esp32-cam-conversions/src/jpeg_codec.rs:1832-2480`
- Modify: `crates/esp32-cam-conversions/src/lib.rs:12-31`
- Test: `crates/esp32-cam-conversions/tests/conv22_fixture_and_proptest.rs`
- Create: `fuzz/fuzz_targets/decode_jpeg_scaled.rs`, `fuzz/fuzz_targets/encode_frame_to_jpeg_cb.rs`
- Modify: `fuzz/Cargo.toml`

**Interfaces:**
- Consumes: `JpegBitReader::decode_block`, `idct_2d`, `PixelSink`, `write_mcu_pixels` (`jpeg_codec.rs:1832-2454`)
- Produces:
  - `pub enum JpegScale { #[default] None = 0, Half = 1, Quarter = 2, Eighth = 3 }` with `pub const fn scaled_dims(self, width: u16, height: u16) -> (u16, u16)` (`(w.div_ceil(1 << shift), h.div_ceil(1 << shift))`)
  - `pub fn decode_jpeg_to_rgb888_scaled(src: &[u8], dst: &mut [u8], scale: JpegScale) -> Result<(u16, u16, usize), CameraError>`
  - `pub fn decode_jpeg_to_rgb565_scaled(src: &[u8], dst: &mut [u8], scale: JpegScale, order: Rgb565Order) -> Result<(u16, u16, usize), CameraError>`

- [ ] **Step 1: Copy the `480x320` fixture and write failing scaled-decode + bounded-buffer tests**

Extract `ad60e5a:test/pictures/test_outside.jpeg` to `crates/esp32-cam-conversions/tests/fixtures/esp32_cam_test_outside_480x320.jpg`.
Add tests in `crates/esp32-cam-conversions/tests/conv22_fixture_and_proptest.rs`:
- `test_jpeg_scaled_decode_all_fixtures_all_scales`: decode `libjpeg_odd_227x149.jpg`, `esp32_cam_test_inside_qvga.jpg` (`320x240`), and `esp32_cam_test_outside_480x320.jpg` (`480x320`) across `None`, `Half`, `Quarter`, and `Eighth` to both RGB888 and RGB565; assert exact output dims (`227x149` -> `114x75`, `57x38`, `29x19`), exact byte counts, and PSNR > 24 dB against downsampled 1:1 reference.
- `test_jpeg_scaled_decode_bounded_buffer_rejects_short_dst`: pass `required_bytes - 1` for every scale and assert `Err(CameraError::BufferTooSmall)` without panics (matching C `test_camera.c` Case 9).

- [ ] **Step 2: Run tests to make sure they fail**

Run: `cargo test -p esp32-cam-conversions --locked test_jpeg_scaled_decode`
Expected: FAIL because `JpegScale` and `_scaled` functions do not exist.

- [ ] **Step 3: Add `JpegScale` downscaling path to `decode_jpeg_internal` and add two fuzz targets**

- For `JpegScale::Eighth`: parse Huffman AC symbols to keep bitstream position exact, skip `idct_2d`, emit single DC sample `((dc / 8) + 128).clamp(0, 255)`.
- For `JpegScale::Half` (4x4 per block) and `JpegScale::Quarter` (2x2 per block): box-average 2x2 / 4x4 sub-blocks of the 8x8 IDCT output (or partial IDCT) into `mcu_w >> shift`, `mcu_h >> shift`, clipped cleanly to `out_w = w.div_ceil(1 << shift)` and `out_h = h.div_ceil(1 << shift)`.
- Add `fuzz/fuzz_targets/decode_jpeg_scaled.rs` (testing all 4 `JpegScale` variants with `MAX_FUZZ_DIM = 256` OOM guard) and `fuzz/fuzz_targets/encode_frame_to_jpeg_cb.rs`, registering both in `fuzz/Cargo.toml`.

- [ ] **Step 4: Run tests, Miri, and fuzz target check**

Run:
```bash
cargo test -p esp32-cam-conversions --locked
cargo +nightly miri test -p esp32-cam-conversions
```
Expected: All PASS.

- [ ] **Step 5: Stage and hold commit until user approves**

---

### Task 7: Add Odd-Width `YUV422` Parity Across BMP, YUV, and JPEG Encoders

**Files:**
- Modify: `crates/esp32-cam-conversions/src/bmp.rs:254-295`
- Modify: `crates/esp32-cam-conversions/src/yuv.rs:312-515`
- Modify: `crates/esp32-cam-conversions/src/jpeg_codec.rs:1285-1414`
- Test: `crates/esp32-cam-conversions/tests/conv22_fixture_and_proptest.rs`

**Interfaces:**
- Consumes: `yuv2rgb_with_range`, `rgb2yuv_with_range` (`yuv.rs`)
- Produces: Odd-width (`width & 1 == 1`) support on `yuv422_to_bmp`, `yuv422_to_rgb888[_with_range]`, `yuv422_to_rgb565[_with_range]`, `yuv422_to_grayscale`, `rgb565_to_yuv422[_with_range]`, and `encode_yuv422_to_jpeg_with_range` (while keeping `yuv422_to_yuv420` requiring even `width` and `height`).

- [ ] **Step 1: Write failing odd-width `YUV422` boundary tests**

Add tests in `crates/esp32-cam-conversions/tests/conv22_fixture_and_proptest.rs`:
- `test_odd_width_yuv422_conversions_match_c_tail_v128`: for `width in [1, 3, 15, 227]` and `height in [1, 5]`, build `width * height * 2` byte YUYV inputs where each odd-row tail is `[y0, u]`; assert `yuv422_to_bmp` writes valid 4-byte-padded BMP with trailing pixel equal to `yuv2rgb(y0, u, 128)`, `yuv422_to_rgb888` / `yuv422_to_rgb565` / `yuv422_to_grayscale` / `rgb565_to_yuv422` succeed, and `encode_yuv422_to_jpeg` produces a valid JPEG decoding to `(width, height)`.
- `test_odd_width_yuv422_rejects_short_source_by_one_byte`: pass `src.len() == width * height * 2 - 1` for `width = 3, height = 2`; assert `Err(CameraError::BufferTooSmall)` across every converter with zero panics.

- [ ] **Step 2: Run tests to make sure they fail**

Run: `cargo test -p esp32-cam-conversions --locked test_odd_width_yuv422`
Expected: FAIL because current code rejects `(width & 1) != 0`.

- [ ] **Step 3: Replace `(width & 1) != 0` rejections with checked row-tail `[y0, u]` + `v = 128` handling**

- For each row of `width * 2` bytes: process `width / 2` full 4-byte `[y0, u, y1, v]` pairs, then if `(width & 1) != 0`, read the final 2 bytes `[y0, u]` and synthesize `v = 128` (matching `ad60e5a:conversions/to_bmp.c:416-423` and `to_jpg.cpp:98-106`).
- In `rgb565_to_yuv422_with_range`, write `[y0, u]` for the trailing odd pixel.
- Update any existing unit tests in `bmp.rs` / `yuv.rs` / `jpeg_codec.rs` that explicitly asserted odd-width rejection to assert valid odd-width output instead.

- [ ] **Step 4: Run conversions tests, proptests, and Miri**

Run:
```bash
cargo test -p esp32-cam-conversions --locked
cargo +nightly miri test -p esp32-cam-conversions
```
Expected: All PASS.

- [ ] **Step 5: Stage and hold commit until user approves**

---

## Workstream C: HAL Lifecycle, NVS Persistence, Buffer Pool & ESP32 Hardware Streaming

### Task 8: Full 26-Field `HalCameraSensor` Bridge, `SavedCameraSettings` Codec, and `CameraSettingsStore` Trait

**Files:**
- Create: `crates/esp32-cam-hal/src/settings_store.rs`
- Modify: `crates/esp32-cam-hal/src/driver.rs:70-235, 565-573, 1205-1305`
- Modify: `crates/esp32-cam-hal/src/lib.rs:1-35`
- Test: `crates/esp32-cam-hal/tests/hal09_stub_sensor.rs`

**Interfaces:**
- Consumes: `CameraStatus`, `PixelFormat`, `FrameSize`, `GainCeiling` (`esp32-cam-types`), `CameraSensor<B>` (`esp32-cam-sensors`)
- Produces:
  - `HalCameraSensor<B>` extended with all 26 `esp_camera_load_from_nvs` setters (all new setters default to `Err(CameraError::NotSupported)` and forward in `impl<B, S: CameraSensor<B>> HalCameraSensor<B> for S`).
  - `pub const SAVED_CAMERA_SETTINGS_BYTES: usize = 32;` (`version = 1`, `pixformat`, 26 `CameraStatus` fields, 4-byte CRC32).
  - `SavedCameraSettings::{to_bytes(&self) -> [u8; 32], from_bytes(buf: &[u8; 32]) -> Result<Self, CameraError>}`.
  - `pub trait CameraSettingsStore { fn save(&mut self, namespace: &str, settings: &SavedCameraSettings) -> Result<(), CameraError>; fn load(&self, namespace: &str) -> Result<SavedCameraSettings, CameraError>; }`
  - `pub struct InMemorySettingsStore<const SLOTS: usize>`
  - `CameraDriver::{save_to_store(&self, store: &mut impl CameraSettingsStore, namespace: &str) -> Result<(), CameraError>, load_from_store(&mut self, store: &impl CameraSettingsStore, namespace: &str) -> Result<(), CameraError>}`

- [ ] **Step 1: Write failing tests for 26-field round-trip and CRC corruption rejection**

Add tests in `crates/esp32-cam-hal/tests/hal09_stub_sensor.rs`:
- `test_saved_camera_settings_32byte_codec_and_crc`: populate all 26 `CameraStatus` fields + `PixelFormat::Jpeg`, serialize with `to_bytes()`, check `from_bytes()` recovers an identical struct, flip 1 bit, and assert `Err(CameraError::CorruptedFrame)`.
- `test_driver_save_and_load_from_store_applies_all_26_setters`: initialize `CameraDriver` with `Ov2640` + `MockSccbBus`, save settings into `InMemorySettingsStore`, reset sensor, call `load_from_store`, assert all supported OV2640 controls match saved state and unsupported controls (`NotSupported`) do not abort load while a bus `I2cError` aborts immediately.

- [ ] **Step 2: Run tests to make sure they fail**

Run: `cargo test -p esp32-cam-hal --features sensors --locked test_saved_camera_settings`
Expected: FAIL because `settings_store` and full 26-field load do not exist.

- [ ] **Step 3: Implement `settings_store.rs` and expand `HalCameraSensor` + `CameraDriver::load_settings`**

- Add the 18 remaining `CameraStatus` setters to `HalCameraSensor<B>` (`set_contrast`, `set_brightness`, `set_saturation`, `set_sharpness`, `set_denoise`, `set_colorbar`, `set_whitebal`, `set_gain_ctrl`, `set_exposure_ctrl`, `set_aec2`, `set_awb_gain`, `set_agc_gain`, `set_aec_value`, `set_special_effect`, `set_wb_mode`, `set_ae_level`, `set_dcw`, `set_raw_gma`) and forward them in the `#[cfg(feature = "sensors")]` blanket impl.
- Update `CameraDriver::load_settings` (`driver.rs:1221-1299`) to apply all 26 setters in the exact order of `ad60e5a:driver/esp_camera.c:488-524`, ignoring `Err(CameraError::NotSupported)` per control and propagating any other `CameraError`, then calling `set_pixformat` and recomputing DMA sizes.
- Implement `settings_store.rs` under `#![forbid(unsafe_code)]` with IEEE CRC32 (no external crate needed).

- [ ] **Step 4: Run HAL tests, clippy, and Miri**

Run:
```bash
cargo test -p esp32-cam-hal --all-features --locked
cargo clippy -p esp32-cam-hal --all-targets --all-features --locked -- -D warnings
```
Expected: All PASS.

- [ ] **Step 5: Stage and hold commit until user approves**

---

### Task 9: Add `CameraDriver::reconfigure`, `set_psram_mode`, and Live Xtensa ESP32 `start_streaming`

**Files:**
- Modify: `crates/esp32-cam-hal/src/driver.rs:820-1475`
- Test: `crates/esp32-cam-hal/tests/hal09_stub_sensor.rs`

**Interfaces:**
- Consumes: `Esp32I2sCamera`, `DmaRing<'static>`, `DmaSizeConfig` (`esp32-cam-ll`)
- Produces:
  - `CameraDriver::reconfigure(&mut self, config: CameraConfig) -> Result<(), CameraError>` (on `Initialized` state)
  - `CameraDriver::set_psram_mode(&mut self, enable: bool) -> Result<(), CameraError>` and `CameraDriver::psram_mode(&self) -> bool`
  - `CameraDriver::start_streaming_with_ring(self, ring: &'static mut DmaRing<'static>) -> Result<CameraDriver<..., Streaming, ...>, CameraError>` (real Xtensa ESP32 DMA start replacing `start_dma` `NotSupported` stub at `driver.rs:1461-1475`!)

- [ ] **Step 1: Write failing tests for `reconfigure` and `set_psram_mode` state transitions**

Add tests in `crates/esp32-cam-hal/tests/hal09_stub_sensor.rs`:
- `test_driver_reconfigure_updates_format_size_and_clears_pool`: initialize with `Qvga`/`Rgb565`, push one frame, call `reconfigure(hd_jpeg_config)`, assert `pool().available_frames() == 0`, `config().frame_size == FrameSize::Hd`, `config().pixel_format == PixelFormat::Jpeg`, and sensor received new format/size SCCB writes.
- `test_driver_set_psram_mode_updates_config_and_dma_alignment`: call `set_psram_mode(true)` and verify `psram_mode() == true`, then `set_psram_mode(false)` and verify `psram_mode() == false`.

- [ ] **Step 2: Run tests to make sure they fail**

Run: `cargo test -p esp32-cam-hal --features sensors --locked test_driver_reconfigure`
Expected: FAIL because `reconfigure` and `set_psram_mode` do not exist.

- [ ] **Step 3: Implement `reconfigure`, `set_psram_mode`, and live Xtensa `start_streaming_with_ring`**

- In `reconfigure`: validate `config`, return all frames in `self.pool`, re-apply `pixel_format`, `frame_size`, `jpeg_quality`, recompute `sample_mode` and `dma_cfg`, and store the new `CameraConfig` only on success (atomic rollback on invalid `config`).
- In `set_psram_mode`: update `config.psram_dma_mode` and re-run `reconfigure` (matching `ad60e5a:driver/esp_camera.c:560-567`).
- Add `start_streaming_with_ring` calling `Esp32I2sCamera::start_with_ring(ring)` under `#[cfg(target_arch = "xtensa")]` while keeping host `start_streaming` working with zero breaking changes.

- [ ] **Step 4: Run host tests and Xtensa clippy**

Run:
```bash
cargo test -p esp32-cam-hal --all-features --locked
cargo +esp clippy --target xtensa-esp32-none-elf -Zbuild-std=core,alloc -p esp32-cam-hal --all-features --release -- -D warnings
```
Expected: PASS on both host and Xtensa targets.

- [ ] **Step 5: Stage and hold commit until user approves**

---

### Task 10: Add `FramePool::take_timeout`, Upstream #871 OV3660 EOI Fallback, and Optional `alloc` `DynamicFramePool`

**Files:**
- Modify: `crates/esp32-cam-ll/src/dma_drain.rs:700-995`
- Modify: `crates/esp32-cam-hal/src/frame_pool.rs:590-660`
- Create: `crates/esp32-cam-hal/src/dynamic_pool.rs`
- Modify: `crates/esp32-cam-hal/Cargo.toml:15-25`
- Modify: `crates/esp32-cam-hal/src/lib.rs:1-35`
- Test: `crates/esp32-cam-ll/src/dma_drain.rs` (unit tests) & `crates/esp32-cam-hal/tests/hal09_stub_sensor.rs`

**Interfaces:**
- Consumes: `MonotonicClock` (Task 3), `verify_jpeg_eoi` / `eoi_probe_window` (`esp32-cam-conversions`), `FbLocation` (`esp32-cam-types`)
- Produces:
  - `find_jpeg_eoi_with_fallback(buf: &[u8], dma_node_size: usize) -> Option<usize>` in `esp32-cam-ll/src/dma_drain.rs` (fast tail scan + upstream PR #871 full-frame fallback when OV3660 appends >1 DMA node of zero padding after `FF D9`)
  - `FramePool::take_timeout<C: MonotonicClock, F: FnMut() -> Result<(), CameraError>>(&mut self, timeout_ms: u32, clock: &mut C, on_poll: F) -> Result<FrameGuard<'_>, CameraError>` (with bounded GDMA reset hook `MAX_GDMA_RESETS = 3`)
  - Cargo feature `alloc = []` on `esp32-cam-hal` exposing `DynamicFramePool` (16-byte aligned heap buffers with `FbLocation` allocator trait so callers can route `Psram` vs `Dram` allocations dynamically like `cam_dma_config`).

- [ ] **Step 1: Write failing tests for OV3660 padded EOI, `take_timeout`, and `DynamicFramePool`**

- In `esp32-cam-ll/src/dma_drain.rs`: `test_pr871_ov3660_padded_eoi_recovered_by_full_frame_fallback` — construct a valid JPEG ending at offset `1024` followed by `8192` trailing zero bytes with `dma_node_size = 2048`; assert tail-only scan misses it while `find_jpeg_eoi_with_fallback` returns `Some(1026)`.
- In `esp32-cam-hal/tests/hal09_stub_sensor.rs`: `test_frame_pool_take_timeout_returns_frame_before_deadline_and_times_out_when_empty` and `#[cfg(feature = "alloc")] test_dynamic_frame_pool_16byte_alignment_and_grab_latest`.

- [ ] **Step 2: Run tests to make sure they fail**

Run: `cargo test -p esp32-cam-ll --locked test_pr871`
Expected: FAIL because `find_jpeg_eoi_with_fallback` does not exist.

- [ ] **Step 3: Implement OV3660 EOI fallback, `take_timeout`, and `dynamic_pool.rs`**

- In `dma_drain.rs`, match `upstream/master:driver/cam_hal.c` PR #871: probe `eoi_probe_window(dma_node_size, len)` first; if missing, perform a full-frame scan for `0xFF 0xD9` and trim to `eoi + 2`.
- In `frame_pool.rs`, implement `take_timeout` using `clock.now_ms()` deadline, invoking `on_poll()` while empty, returning `CameraError::Timeout` once elapsed `>= timeout_ms`.
- In `dynamic_pool.rs` (`#![forbid(unsafe_code)]`, `#[cfg(feature = "alloc")]`), back each frame slot with a `Vec<[u128; ...]` or `AlignedVec` wrapper guaranteeing 16-byte alignment without `unsafe`.

- [ ] **Step 4: Run tests and Miri**

Run:
```bash
cargo test -p esp32-cam-ll -p esp32-cam-hal --all-features --locked
cargo +nightly miri test -p esp32-cam-ll
```
Expected: All PASS.

- [ ] **Step 5: Stage and hold commit until user approves**

---

## Workstream D: Multi-SoC Live Hardware Support (`ESP32-S2`, `ESP32-S3`, `ESP32-S31`)

### Task 11: Invariant 72 SDK Header Provenance & Per-Chip `verify_invariants` Registration

> [!IMPORTANT]
> Local scan on `2026-12-13` showed `/home/console-admin/esp-matter-build/esp-idf/components/soc/` does not exist on this host. Complete this provenance task **before** writing any live `ESP32-S2`, `ESP32-S3`, or `ESP32-S31` MMIO code.

**Files:**
- Modify: `crates/xtask/src/verify_invariants.rs:50-160`
- Modify: `crates/esp32-cam-ll/src/esp32s2_i2s.rs:20-45` (fix `I2S0I_WS_IN_IDX` bug)
- Test: `crates/xtask/tests/cli_parity.rs`

**Interfaces:**
- Consumes: Pinned upstream Espressif `esp-idf` SDK headers (`soc/{esp32,esp32s2,esp32s3,esp32s31}/register/soc/{i2s_reg.h,lcd_cam_reg.h,gdma_reg.h,axi_dma_reg.h,gpio_reg.h,gpio_sig_map.h,system_reg.h,hp_sys_clkrst_reg.h,ledc_reg.h}` — read from an external checkout outside the repo, NEVER copied into the repo so `verify-pure-rust` stays green!)
- Produces: Per-chip `AUTHORITATIVE_MMIO_REGISTERS_ESP32`, `AUTHORITATIVE_MMIO_REGISTERS_ESP32S2`, `AUTHORITATIVE_MMIO_REGISTERS_ESP32S3`, and `AUTHORITATIVE_MMIO_REGISTERS_ESP32S31` in `crates/xtask/src/verify_invariants.rs`, audited by `cargo xtask verify-invariants`.

- [ ] **Step 1: Write failing `xtask` test expecting multi-SoC register table enforcement**

Add a test in `crates/xtask/tests/cli_parity.rs` verifying that `verify_invariants` audits `esp32s2_i2s.rs`, `esp32s3_lcd_cam.rs`, and `esp32s31_lcd_cam.rs` and rejects any unregistered `const *_REG: usize = 0x...` address.

- [ ] **Step 2: Run `xtask` test to make sure it fails**

Run: `cargo test -p xtask --locked`
Expected: FAIL because `verify_invariants.rs` currently scans only ESP32 constants.

- [ ] **Step 3: Audit official `esp-idf` headers for S2/S3/S31, register every base/offset/signal in `verify_invariants.rs`, and fix `esp32s2_i2s.rs` `I2S0I_WS_IN_IDX`**

- Verify and record exact hex addresses with SDK tag/commit provenance comments in `crates/xtask/src/verify_invariants.rs`:
  - `ESP32-S2`: `I2S0`, `SYSTEM_PERIP_CLK_EN0_REG`, `GPIO`, `IO_MUX`, `LEDC`, `I2S0I_WS_IN_IDX`, `I2S0I_DATA_IN0_IDX`..`15`, `I2S0I_V_SYNC_IDX`, `I2S0I_H_ENABLE_IDX`.
  - `ESP32-S3`: `LCD_CAM` (`0x6004_1000`), `GDMA` (`0x6003_F000`), `SYSTEM`, `GPIO`, `IO_MUX`, `CAM_CLK_IDX`, `CAM_DATA_IN0_IDX`..`15`, `CAM_V_SYNC_IDX`, `CAM_H_ENABLE_IDX`, `CAM_PCLK_IDX`, `SIG_GPIO_OUT_IDX`.
  - `ESP32-S31`: `LCD_CAM`, `AXI_DMA`, `HP_SYS_CLKRST`, `GPIO`, `CAM_CLK_PAD_OUT_IDX`, `CAM_DATA0_IN_PAD_IN_IDX`..`15`, `SIG_GPIO_OUT_IDX`.
- Replace the wrong ESP32 (`28`) `I2S0I_WS_IN_IDX` constant in `crates/esp32-cam-ll/src/esp32s2_i2s.rs:24-31` with the verified ESP32-S2 signal index.

- [ ] **Step 4: Run `xtask` tests and `verify-invariants`**

Run:
```bash
cargo test -p xtask --locked
cargo xtask verify-invariants --allow-missing-bootloader
cargo xtask verify-pure-rust --allow-phase1
```
Expected: All PASS with Exit Code 0.

- [ ] **Step 5: Stage and hold commit until user approves**

---

### Task 12: Add Real `XclkHardware` Trait (LEDC & `LCD_CAM` + PR #873 Deinit Detach) and `CacheSync` PSRAM Coherency Trait

**Files:**
- Modify: `crates/esp32-cam-ll/src/xclk.rs:1-266`
- Create: `crates/esp32-cam-ll/src/cache.rs`
- Modify: `crates/esp32-cam-ll/src/lib.rs:1-40`
- Test: `crates/esp32-cam-ll/src/xclk.rs` & `crates/esp32-cam-ll/src/cache.rs`

**Interfaces:**
- Consumes: `align_cache_region`, `XclkController` (`xclk.rs`), verified `LEDC`/`LCD_CAM`/`GPIO` constants (Task 11)
- Produces:
  - `pub trait XclkHardware { fn enable_out_clock(&mut self, pin: u8, freq_hz: u32, timer: u8, channel: u8) -> Result<(), CameraError>; fn disable_out_clock(&mut self, pin: u8, channel: u8) -> Result<(), CameraError>; }`
  - `pub struct MockXclkHardware` (records enable/disable transitions and final pad state for host tests)
  - `pub trait CacheSync { fn invalidate_region(&mut self, addr: usize, len: usize); fn writeback_region(&mut self, addr: usize, len: usize); }` + `NoopCacheSync` + target-specific ROM cache sync adapters (32-byte / 64-byte aligned via `align_cache_region`).

- [ ] **Step 1: Write failing tests for `XclkHardware` stop-on-deinit (#873) and `CacheSync` alignment**

- In `xclk.rs`: `test_xclk_disable_detaches_pin_and_stops_clock` — verify `XclkController::disable_with_hw` invokes `disable_out_clock` and transitions state to disabled (idempotent on second call).
- In `cache.rs`: `test_cache_sync_rounds_unaligned_psram_range_to_line_boundary` — pass `(addr = 0x3C00_0005, len = 100)` with 32-byte and 64-byte line sizes; assert `invalidate_region` and `writeback_region` receive aligned `(start, aligned_len)` matching `ad60e5a:driver/cam_hal.c:104-116`.

- [ ] **Step 2: Run tests to make sure they fail**

Run: `cargo test -p esp32-cam-ll --locked test_xclk_disable`
Expected: FAIL because `XclkHardware` and `cache.rs` do not exist.

- [ ] **Step 3: Implement `XclkHardware` and `cache.rs` while keeping `xclk.rs` `#![forbid(unsafe_code)]`**

- Keep pure-Rust trait + `MockXclkHardware` in `xclk.rs` (`#![forbid(unsafe_code)]`).
- Place target MMIO LEDC `enable_out_clock` (`LEDC_TIMER_1_BIT`, `duty = 1`, `hpoint = 0`) / `disable_out_clock` (`ledc_stop` + pad low) and `LCD_CAM` `cam_clk_sel = 0; cam_update = 1; detach SIG_GPIO_OUT_IDX low` inside the SoC MMIO modules (`esp32_i2s.rs`, `esp32s2_i2s.rs`, `esp32s3_lcd_cam.rs`, `esp32s31_lcd_cam.rs`).
- Add `cache.rs` with `CacheSync`, `AlignedCacheSync<C>`, and target ROM hooks (`#[cfg(all(target_arch = "xtensa", any(feature = "esp32s2", feature = "esp32s3")))]`).

- [ ] **Step 4: Run tests, Miri, and invariants**

Run:
```bash
cargo test -p esp32-cam-ll --locked
cargo +nightly miri test -p esp32-cam-ll
cargo xtask verify-invariants --allow-missing-bootloader
```
Expected: All PASS.

- [ ] **Step 5: Stage and hold commit until user approves**

---

### Task 13: Add Feature-Gated Live MMIO for `ESP32-S2` (`I2S0`) and `ESP32-S3` (`LCD_CAM` + AHB `GDMA` + PR #868 & #873)

**Files:**
- Modify: `crates/esp32-cam-ll/Cargo.toml` (add features `esp32`, `esp32s2`, `esp32s3`, `esp32s31`)
- Modify: `crates/esp32-cam-ll/src/esp32s2_i2s.rs`
- Modify: `crates/esp32-cam-ll/src/esp32s3_lcd_cam.rs`
- Test: `crates/esp32-cam-ll/src/esp32s2_i2s.rs`, `crates/esp32-cam-ll/src/esp32s3_lcd_cam.rs`

**Interfaces:**
- Consumes: Verified S2/S3 MMIO constants (Task 11), `XclkHardware` + `CacheSync` (Task 12), `Lldesc` / `DmaRing` (`dma_ring.rs`)
- Produces:
  - `#[cfg(all(target_arch = "xtensa", feature = "esp32s2"))]` live `I2S0` MMIO path on `Esp32S2I2sCamera` (`AtomicBool` singleton lock, `dma_align = 64`, verified S2 `I2S0I_DATA_IN0_IDX + 8 + i` & `I2S0I_WS_IN_IDX`)
  - `#[cfg(all(target_arch = "xtensa", feature = "esp32s3"))]` live `LCD_CAM` + AHB `GDMA` (`peri_sel = 5`) MMIO path on `Esp32S3LcdCam` with hardware `conv_mode`, `psram_mode` descriptor chaining, PR #868 `is_psram_frame_complete(descs: &[Lldesc], expected_bytes: usize) -> bool`, and PR #873 `deinit()` setting `cam_clk_sel = 0`, `cam_update = 1`, and detaching `CAM_CLK` driven low.

- [ ] **Step 1: Write failing tests for S3 PR #868 incomplete PSRAM frame drop and PR #873 `deinit` XCLK stop**

- In `esp32s3_lcd_cam.rs`:
  - `test_s3_pr868_drops_incomplete_psram_dma_frame`: build a 3-descriptor chain where descriptor 2 has `len < size` (partial write); assert `is_psram_frame_complete` returns `false`, and returns `true` only when every descriptor reaches full capacity or terminates cleanly at EOF.
  - `test_s3_pr873_deinit_zeros_cam_clk_sel_and_detaches_xclk_pin`: configure `pin_xclk = Some(10)`, call `start()` then `deinit()`, assert `cam_ctrl.cam_clk_sel == 0`, `cam_ctrl.cam_update == 1`, and `xclk_pin_detached_low == true`.
- In `esp32s2_i2s.rs`:
  - `test_s2_psram_dma_align_64_and_signal_indices`: assert `dma_align == 64` in `psram_mode` and data/WS signal routing uses verified ESP32-S2 indices.

- [ ] **Step 2: Run tests to make sure they fail**

Run: `cargo test -p esp32-cam-ll --locked test_s3_pr868`
Expected: FAIL because `is_psram_frame_complete` and PR #873 detach tracking do not exist.

- [ ] **Step 3: Implement S2 and S3 live MMIO paths behind `#[cfg(all(target_arch = "xtensa", feature = "..."))]`**

- Mirror `esp32_i2s.rs`'s proven `AtomicBool` singleton + spinlock + `xtensa_mmio_read`/`xtensa_mmio_write` architecture so host builds continue executing the in-memory register models under Miri while target builds touch verified hardware MMIO.
- Document every `unsafe` MMIO access with `// JUSTIFICATION:` and `// SAFETY:` referencing the Task 11 SDK header table.

- [ ] **Step 4: Run host tests, Miri, invariants, and S2/S3 feature checks**

Run:
```bash
cargo test -p esp32-cam-ll --all-features --locked
cargo +nightly miri test -p esp32-cam-ll
cargo xtask verify-invariants --allow-missing-bootloader
```
Expected: All PASS.

- [ ] **Step 5: Stage and hold commit until user approves**

---

### Task 14: Add `ESP32-S31` Backend (Upstream PR #872) and Multi-SoC `CameraLlBackend` Dispatch in `esp32-cam-hal`

**Files:**
- Modify: `crates/esp32-cam-hal/src/board_pins.rs:10-95` (add `TargetChip::Esp32S31` + pin validation rules)
- Create: `crates/esp32-cam-ll/src/esp32s31_lcd_cam.rs`
- Create: `crates/esp32-cam-ll/src/backend.rs`
- Modify: `crates/esp32-cam-ll/src/lib.rs`
- Modify: `crates/esp32-cam-hal/src/driver.rs:890-920, 1150-1475`
- Test: `crates/esp32-cam-ll/src/esp32s31_lcd_cam.rs`, `crates/esp32-cam-hal/tests/hal09_stub_sensor.rs`

**Interfaces:**
- Consumes: Verified S31 SDK constants (Task 11), `XclkHardware`, `CacheSync` (Task 12), `Esp32I2sCamera`/`Esp32S2I2sCamera`/`Esp32S3LcdCam` (Task 13)
- Produces:
  - `TargetChip::Esp32S31` (`board_pins.rs`)
  - `AxiDmaDesc` (`#[repr(C, align(8))]`, 32-bit `inlink_addr_chn`) and `Esp32S31LcdCam` (in-memory model on host + `#[cfg(all(target_arch = "riscv32", feature = "esp32s31"))]` live `LCD_CAM` + AXI `GDMA` + `HP_SYS_CLKRST` + PR #873 XCLK detach)
  - `pub trait CameraLlBackend` in `esp32-cam-ll/src/backend.rs` implemented for all four SoC backends (`Esp32I2sCamera`, `Esp32S2I2sCamera`, `Esp32S3LcdCam`, `Esp32S31LcdCam`) so `CameraDriver` accepts any SoC cleanly instead of hardcoding `TargetChip::Esp32` at `driver.rs:903-908`.

- [ ] **Step 1: Write failing tests for `Esp32S31LcdCam` AXI descriptors, clock gating, and `CameraLlBackend` dispatch**

- In `esp32s31_lcd_cam.rs`:
  - `test_s31_axi_descriptor_8byte_alignment_and_32bit_link_addr`
  - `test_s31_pr873_deinit_gates_hp_sys_clkrst_and_detaches_xclk`
- In `esp32-cam-hal/tests/hal09_stub_sensor.rs`:
  - `test_camera_driver_accepts_esp32_s2_s3_and_s31_backends`: verify `CameraDriver` initializes and captures frames on all four `TargetChip` variants through `CameraLlBackend`.

- [ ] **Step 2: Run tests to make sure they fail**

Run: `cargo test -p esp32-cam-ll --locked test_s31`
Expected: FAIL because `esp32s31_lcd_cam.rs` and `TargetChip::Esp32S31` do not exist.

- [ ] **Step 3: Implement `esp32s31_lcd_cam.rs`, `backend.rs`, and wire `CameraLlBackend` into `CameraDriver`**

- Port `upstream/master:target/esp32s31/ll_cam.c` behavior (`cam_ctrl.cam_update_reg`, `cam_rgb_yuv.cam_conv_enable`, `AXI_DMA` 8-byte aligned descriptors, `HP_SYS_CLKRST` bus clock enable/reset, `CAM_CLK_PAD_OUT_IDX` detach low on `deinit`).
- Keep default `CameraDriver` type parameter `Backend = Esp32I2sCamera` so existing callers remain 100% source-compatible.

- [ ] **Step 4: Run workspace host tests, Miri, invariants, and Xtensa build**

Run:
```bash
cargo test -p esp32-cam-types -p esp32-cam-ll -p esp32-cam-hal --all-features --locked
cargo +nightly miri test -p esp32-cam-ll -p esp32-cam-types
cargo xtask verify-invariants --allow-missing-bootloader
```
Expected: All PASS.

- [ ] **Step 5: Stage and hold commit until user approves**

---

## Workstream E: Klipper Firmware Scenarios & Standalone Examples

### Task 15: Add Flash-Persisted `/control` Settings (`KCFG`) and Legacy Port 80 Stream Redirect in `klipper-cam-fw`

**Files:**
- Modify: `crates/klipper-cam-fw/src/prov_store.rs:50-140`
- Modify: `crates/klipper-cam-fw/src/http.rs:2460-2525, 2610-2700`
- Modify: `crates/klipper-cam-fw/src/main.rs` (boot-time load of saved camera settings after `WifiController` / camera init — strictly zero flash reads before Wi-Fi init per Invariant 70!)
- Test: `crates/klipper-cam-fw/src/prov_store.rs` & `crates/klipper-cam-fw/src/http.rs` (unit tests)

**Interfaces:**
- Consumes: `SavedCameraSettings::{to_bytes, from_bytes}`, `SAVED_CAMERA_SETTINGS_BYTES` (Task 8)
- Produces:
  - `FLAG_CAMERA_SETTINGS_VALID: u8 = 0x04` and `OFF_CAMERA_SETTINGS = 187..219` (32 bytes inside existing `KCFG` v1 `OFF_RESERVED = 187..252`, keeping 33 reserved bytes and full backward compatibility with existing v1 flash records!)
  - `KcfgCameraSettingsStore` implementing `CameraSettingsStore`
  - `POST /control?...&save=1` (saves current `CameraControlState` to `KCFG` flash) and `POST /control/reset` (clears `FLAG_CAMERA_SETTINGS_VALID` and restores defaults)
  - `GET :80/stream` and `GET /?action=stream` return `307 Temporary Redirect` with `Location: http://<host>:81/stream` (preserving Port 80's non-blocking pool while restoring legacy C URL compatibility for Moonraker/Mainsail/browser clients).

- [ ] **Step 1: Write failing unit tests for `KCFG` camera settings round-trip and Port 80 stream redirect**

- In `prov_store.rs`: `test_kcfg_v1_camera_settings_roundtrip_preserves_wifi_fields` and `test_kcfg_v1_without_camera_flag_loads_wifi_cleanly`.
- In `http.rs`: `test_port80_stream_and_action_stream_return_307_to_port81` (assert `307 Temporary Redirect`, `Location: http://172.22.1.52:81/stream`) and `test_post_control_save_persists_to_flash_store`.

- [ ] **Step 2: Run tests to make sure they fail**

Run: `cargo test -p klipper-cam-fw --locked test_kcfg_v1_camera_settings`
Expected: FAIL because `OFF_CAMERA_SETTINGS` and `307` redirect do not exist yet.

- [ ] **Step 3: Wire `OFF_CAMERA_SETTINGS` in `prov_store.rs`, `/control` save/reset + `307` redirect in `http.rs`, and deferred boot load in `main.rs`**

- **Invariant 70 Guard**: Load `SavedCameraSettings` from `KCFG` strictly **after** network/Wi-Fi init (never before!), reusing the already-read `KCFG` record in RAM so zero extra boot-time flash reads happen.
- Sanitize `Host` header before building `Location: http://<host>:81/stream` (strip port suffix, reject CR/LF or invalid host chars with `400 Bad Request`).

- [ ] **Step 4: Run `klipper-cam-fw` tests and Xtensa release build + size gate**

Run:
```bash
cargo test -p klipper-cam-fw --locked
cargo +esp clippy --target xtensa-esp32-none-elf -Zbuild-std=core,alloc -p klipper-cam-fw --release -- -D warnings
cargo xtask verify-invariants --allow-missing-bootloader
```
Expected: All PASS.

- [ ] **Step 5: Stage and hold commit until user approves**

---

### Task 16: Add `klipper-cam-fw --features ota-only` Recovery Mode and Standalone `take_picture` Example

**Files:**
- Modify: `crates/klipper-cam-fw/Cargo.toml:9-20` (add `ota-only = []`)
- Modify: `crates/klipper-cam-fw/src/main.rs` (skip Core 1 / I2S0 / OV2640 init under `#[cfg(feature = "ota-only")]`, keep Port 80 `/`, `/status`, `/update` + rollback cancellation)
- Create: `crates/esp32-cam-hal/examples/take_picture.rs` (pure-Rust counterpart to `ad60e5a:examples/camera_example/main/take_picture.c`)
- Test: `crates/klipper-cam-fw/tests/wp09_build_policy.rs`

**Interfaces:**
- Consumes: `CameraDriver`, `WroverKitPins`, `CameraAutofocus`, `MonotonicClock` (Tasks 3, 9), `klipper-cam-fw` OTA stack (`ota.rs`, `http.rs`)
- Produces:
  - `cargo +esp build --target xtensa-esp32-none-elf -Zbuild-std=core,alloc -p klipper-cam-fw --features ota-only --release` (minimal camera-off OTA recovery firmware matching `ota_minimal.c`)
  - `cargo run -p esp32-cam-hal --features sensors --example take_picture` (runnable host-verified demo showing `WroverKitPins`, `RGB565`/`QVGA`, `CameraDriver::init`, optional `CameraAutofocus`, and RAII `FrameGuard` loop).

- [ ] **Step 1: Write failing policy test for `ota-only` build mode and example compilation**

Add a test in `crates/klipper-cam-fw/tests/wp09_build_policy.rs` that asserts `ota-only` mode reports `"camera_enabled":false` and `"stream_active":false` on `/status` and accepts valid `POST /update` with `X-OTA-Token`.

- [ ] **Step 2: Run test to make sure it fails**

Run: `cargo test -p klipper-cam-fw --features ota-only --locked`
Expected: FAIL because feature `ota-only` does not exist in `Cargo.toml`.

- [ ] **Step 3: Implement `ota-only` feature gating in `klipper-cam-fw` and write `crates/esp32-cam-hal/examples/take_picture.rs`**

- Under `#[cfg(feature = "ota-only")]`, skip `OV2640` SCCB init, `I2S0` DMA setup, Core 1 launch, and Port 81 stream sockets while keeping `arm_rtc_wdt_15s()`, Wi-Fi bring-up, Port 80 `/`, `/status`, `/update`, and `on_wifi_got_ip_cancel_rollback()`.
- Write `crates/esp32-cam-hal/examples/take_picture.rs` mirroring `take_picture.c` (`WroverKitPins`, `PixelFormat::Rgb565`, `FrameSize::Qvga`, `fb_count = 1`, `FbLocation::Psram`, `20 MHz`, optional `af_init(AfMode::Auto)`, capture loop printing byte length and dropping `FrameGuard`).

- [ ] **Step 4: Run tests, example build, and Xtensa `ota-only` clippy/build**

Run:
```bash
cargo test -p klipper-cam-fw --features ota-only --locked
cargo run -p esp32-cam-hal --features sensors --example take_picture --locked
cargo +esp clippy --target xtensa-esp32-none-elf -Zbuild-std=core,alloc -p klipper-cam-fw --features ota-only --release -- -D warnings
```
Expected: All PASS.

- [ ] **Step 5: Stage and hold commit until user approves**

---

## Workstream F: Test Suite Parity, Multi-SoC CI, Packaging & Docs

### Task 17: Build 10-Case C Unity Test Parity Suite (`test/test_camera.c` Counterpart)

**Files:**
- Create: `crates/esp32-cam-hal/tests/c_parity_suite.rs`
- Test: `crates/esp32-cam-hal/tests/c_parity_suite.rs`

**Interfaces:**
- Consumes: `CameraDriver`, `FramePool`, `EmbeddedHalSccb`, `MockSccbBus`, `decode_jpeg_to_rgb888_scaled`, `decode_jpeg_to_rgb565_scaled`, fixtures (`227x149`, `320x240`, `480x320`)
- Produces: Named 1:1 Rust parity tests for all 10 `TEST_CASE` entries in `ad60e5a:test/test_camera.c` and `upstream/master:test/test_camera.c`:
  1. `test_c_parity_01_init_deinit_cycle`
  2. `test_c_parity_02_take_rgb565_picture`
  3. `test_c_parity_03_take_yuv422_picture`
  4. `test_c_parity_04_take_jpeg_picture`
  5. `test_c_parity_05_driver_performance_throughput`
  6. `test_c_parity_06_decode_227x149_jpeg`
  7. `test_c_parity_07_decode_320x240_jpeg`
  8. `test_c_parity_08_decode_480x320_jpeg`
  9. `test_c_parity_09_bounded_jpeg_decode_respects_output_size`
  10. `test_c_parity_10_shared_i2c_bus_with_second_device` (demonstrates `embedded_hal::i2c::I2c` sharing via `RefCell`/bus wrapper between `EmbeddedHalSccb` and a mock peer I2C peripheral at another 7-bit address without bus collision).

- [ ] **Step 1: Write all 10 tests in `crates/esp32-cam-hal/tests/c_parity_suite.rs`**

Assert concrete pixel counts, valid JFIF SOI/EOI/dimensions, bounded buffer errors (`required - 1`), zero leaked pool leases after 20 rapid frames, and interleaved peer I2C transactions on the shared bus.

- [ ] **Step 2: Run the 10-case parity suite**

Run: `cargo test -p esp32-cam-hal --all-features --test c_parity_suite --locked`
Expected: All 10 tests PASS.

- [ ] **Step 3: Stage and hold commit until user approves**

---

### Task 18: Expand Multi-SoC CI Matrix, Polish Crate Packaging Metadata, and Refresh `README.md`

**Files:**
- Modify: `.github/workflows/rust.yml`
- Modify: `crates/esp32-cam-{types,sccb,sensors,conversions,ll,hal}/Cargo.toml` (ensure complete `description`, `keywords`, `categories`, `repository`, `readme`, `license` metadata for `crates.io` consumption)
- Modify: `README.md`

**Interfaces:**
- Consumes: All feature flags added in Tasks 1–17 (`gc-windowing-default`, `alloc`, `esp32`, `esp32s2`, `esp32s3`, `esp32s31`, `ota-only`, `examples/take_picture.rs`)
- Produces:
  - CI checks covering default features, `--no-default-features`, `--features ov3640`, `--features gc-windowing-default`, `--features alloc`, `--features ota-only`, `--example take_picture`, and `esp32-cam-ll` feature matrix (`esp32`, `esp32s2`, `esp32s3`, `esp32s31`).
  - Accurate `README.md` documenting all 13 workspace crates, explicit sibling-repo ownership (`esp32-rust-bootloader`, `esp32-wifi-mac-rs`), `cargo xtask` commands (replacing stale `scripts/ota_deploy.py` and `esp-radio` references), SoC support matrix, and all new APIs.

- [ ] **Step 1: Update `.github/workflows/rust.yml`, library crate `Cargo.toml` metadata, and `README.md`**

- Keep `.github/workflows/rust.yml` within the existing 4-job structure (`host`, `miri`, `xtensa`, `invariants`), adding feature-matrix checks to `host` and `ota-only` clippy check to `xtensa`.
- Update `README.md` tables and build commands so every command and crate count matches live `HEAD` and `CLAUDE.md`.

- [ ] **Step 2: Run the full repository verification gate suite**

Run:
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test -p esp32-cam-sensors --features gc-windowing-default --locked
cargo test -p esp32-cam-hal --all-features --locked
cargo test -p esp32-cam-ll --all-features --locked
cargo test -p klipper-cam-fw --features ota-only --locked
cargo deny check
cargo xtask verify-invariants --allow-missing-bootloader
cargo xtask verify-pure-rust --allow-phase1
cargo +nightly miri test -p esp32-cam-ll -p esp32-cam-conversions -p esp32-cam-types
cargo +esp clippy --target xtensa-esp32-none-elf -Zbuild-std=core,alloc --workspace --release -- -D warnings
cargo +esp build --target xtensa-esp32-none-elf -Zbuild-std=core,alloc -p klipper-cam-fw --release
```
Expected: Every gate exits `0`, zero warnings, and `klipper-cam-fw` image stays `<= 0x1B0000` bytes.

- [ ] **Step 3: Stage and hold commit until user approves**
