# Single-Firmware Configurable Camera Roles Design (`BalancedHd`, `HighFpsStream`, `TimelapseStill`)

**Date**: 2026-12-14
**Target Hardware**: `ESP32-WROVER-DEV` (`4 MiB` QPI PSRAM, `OV2640` sensor)
**Primary Crate**: `crates/klipper-cam-fw`

## 1. Intent and Purpose

A single `ESP32-WROVER` + `OV2640` board cannot deliver `20+ FPS` live video and flicker-free `1600x1200` timelapse stills at the same time. Resolution switches stall the `OV2640` DSP for `250-400 ms` and disturb auto-exposure. Continuous `1280x720` video also saturates single-slot STA Wi-Fi goodput (`~1.56 Mbps`) at `~6.2 FPS`.

The user wants **one unified firmware binary** with **runtime-selectable, flash-persisted roles** so two identical `ESP32-WROVER` (`OV2640`) modules can split the 3D-printer job:

- **Module A (`HighFpsStream`)**: Runs `640x480` (`FrameSize::Vga`) inside the `2x2`-bin `SVGA` (`25 FPS`) sensor readout for `18-24 FPS` real-time print supervision.
- **Module B (`TimelapseStill`)**: Runs `1600x1200` (`FrameSize::Uxga`) at `QS = 3`, turns off Port 81 video to save 2.4 GHz airtime, locks manual exposure/gain/white-balance, and captures a fresh post-park frame on `GET /snapshot`.
- **Default (`BalancedHd`)**: Preserves `1280x720` (`FrameSize::Hd`, `QS = 12`) hybrid stream + instant cached snapshot behavior on unconfigured or legacy boards.

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
1. Ship one firmware binary (`klipper-cam-fw`) that switches roles live over HTTP (`/control`, `/panel`, and optional `POST /setup` `role` field) without a device reboot.
2. Persist the selected `CameraRole` and manual sensor locks (`aec_value`, `agc_gain`, `wb_mode`, `quality` `2..=63`) in the dual-sector `KCFG` flash store (`prov_store.rs`) with full v1 backward compatibility.
3. Expand `TripleFrameBuffer` and Core 1 `I2S0` DMA frame bounds from `128 KiB` to `512 KiB` per slot (`1.5 MiB` total across 3 slots, `~1.33 MiB` free PSRAM left).
4. Shut off Port 81 `/stream` (`503 Service Unavailable`) when `role == CameraRole::TimelapseStill` so Module B emits zero background stream traffic between layer changes.
5. Make `GET /snapshot` (and `GET /?action=snapshot`) wait non-blockingly for a fresh frame captured *after* request arrival (`<= 400 ms` deadline) when `role == CameraRole::TimelapseStill`.

### Non-Goals
- Multi-megapixel `OV5640`/`OV3660` runtime auto-detection in `klipper-cam-fw` (both target boards use `ESP32-WROVER` + `OV2640`).
- Uncompressed `3.66 MiB` `YUV422` capture or software DCT JPEG re-encode on Core 0.

### Anti-Goals
- Separate compile-time firmware binaries per camera module (`R8-9` forbids new Cargo features without a deviation, and two OTA binaries risk cross-flashing).
- Any NOR flash read prior to `wifi_driver.init` (violates Invariant 70.4 cold-boot safety).
- Blocking `delay_millis` waits inside the Core 0 `smoltcp` event loop while waiting for a fresh timelapse frame.

## 3. Architectural Constraints

1. **Cold-Boot Safety (Invariant 70)**: `init_psram_and_run_hil` runs before `wifi_driver.init` and `ProvStore::load`. PSRAM slot layout (`3 x 512 KiB`) must stay identical across all three roles so role restoration after `ProvStore::load` and live `/control` switches need zero PSRAM reallocation and zero reboot.
2. **Board Pinout Safety (Invariant 71)**: `GPIO 4` (`CAM_PIN_D0`) remains strictly input-only on `ESP32-WROVER-DEV`.
3. **Pure-Rust & Safety-Critical Rules (`CLAUDE.md`, `safety-critical-rust.md`, `rust-pro-style.md`)**:
   - Zero new `.py`, `.sh`, `.c`, `.h`, or `.S` files (`cargo xtask verify-pure-rust --allow-phase1`).
   - All new and modified non-test Rust functions must obey `R1..R10` (`<= 60` lines after `rustfmt`, bounded loops, zero `unwrap`/`expect`/`panic!`, zero post-init heap allocations, zero new `unsafe` or `#[cfg]` without prior written user deviation approval).
   - Firmware image size must remain `<= 0x1B0000` (`1,769,472 B`).
4. **Flash Schema Backward Compatibility (`prov_store.rs`)**: Existing `256`-byte `KCFG` v1 records on deployed boards store `SavedCameraSettings` at bytes `187..219` and zero bytes `219..252` before the trailing CRC32 (`252..256`). Encoding `CameraRole::BalancedHd` as `0u8` at byte `219` keeps every existing `KCFG` flash record valid without migration or credential loss.

## 4. Approaches Considered

### Approach A (Selected) — Live-Switchable Role Presets with `3 x 512 KiB` Hardware-JPEG Slots
- Carves `3 x 512 KiB` PSRAM slots once at boot (`~1.33 MiB` PSRAM remains free), stores `CameraRole` (`0..=2`) at `KCFG` byte `219`, widens `OV2640` hardware JPEG `QS` down to `2`, disables Port 81 in `TimelapseStill`, persists manual `aec_value` / `agc_gain` / `wb_mode`, and performs non-blocking fresh post-request `/snapshot` waits (`~80-160 ms`, `< 0.25 s` park pause).
- **Why chosen**: Switches roles live with zero reboot, keeps toolhead park pauses short (`< 0.25 s`) to avoid hotend ooze, preserves `> 1.3 MiB` free PSRAM headroom, and obeys Invariant 70.4 cleanly.

### Approach B (Rejected) — Boot-Switched `3.66 MiB` Uncompressed `YUV422` + Software `Q98`/BMP
- Repartitions PSRAM after `ProvStore::load` to dedicate `3,840,000 B` (`3.66 MiB`) to one raw `1600x1200` `YUV422` buffer (`< 100 KiB` free PSRAM), requires a reboot on role change, and runs software `Q98` JPEG or `BMP` serialization (`~2-4 s` layer pause).
- **Why rejected**: Multi-second park pauses cause hotend ooze on 3D prints, `< 100 KiB` PSRAM headroom is tight, role changes require a reboot, and `QS = 2..3` hardware JPEG already matches the optical resolution of the stock `OV2640` M12 lens.

## 5. Detailed Design Specification

### 5.1 `CameraRole` Domain Type (`crates/klipper-cam-fw/src/http.rs`, re-exported in `lib.rs`)

Define a `#[repr(u8)]` copyable enum:

| Variant | Discriminant (`u8`) | Wire / JSON Label | Preset `framesize` | Preset `quality` | Preset Exposure / Gain | Port 81 `/stream` | Port 80 `/snapshot` |
|---|---|---|---|---|---|---|---|
| `BalancedHd` | `0` | `"balanced_hd"` | `FrameSize::Hd` (`1280x720`) | `12` | `aec=true, agc=true, awb=true` | Enabled | Instant cached slot |
| `HighFpsStream` | `1` | `"high_fps_stream"` | `FrameSize::Vga` (`640x480`) | `14` | `aec=true, agc=true, awb=true` | Enabled (`18-24 FPS`) | Instant cached slot |
| `TimelapseStill` | `2` | `"timelapse_still"` | `FrameSize::Uxga` (`1600x1200`) | `3` | `aec=true, agc=false, agc_gain=0, awb=true` | Disabled (`503`) | Fresh post-request frame (`<= 400 ms` wait) |

- **Role selection vs fine-grained overrides**:
  - **[Builder Call 1]** Applying `var=role&val=0|1|2` on `/control` sets `control_state.role` AND loads that role's preset fields:
    - `0` (`BalancedHd`): `framesize = FrameSize::Hd`, `quality = 12`, `aec = true`, `agc = true`, `awb = true`.
    - `1` (`HighFpsStream`): `framesize = FrameSize::Vga`, `quality = 14`, `aec = true`, `agc = true`, `awb = true`.
    - `2` (`TimelapseStill`): `framesize = FrameSize::Uxga`, `quality = 3`, `agc = false`, `agc_gain = 0` (leaves `aec`, `aec_value`, `awb`, and `wb_mode` untouched during a live switch, while `CameraControlState::for_role(TimelapseStill)` initializes `aec = true`, `aec_value = 300`, `awb = true`, `wb_mode = 0`).
    All role switches mark `dirty = true` and `quality_needs_reapply = true`.
  - After a role is set, the user can still adjust any individual parameter (`framesize`, `quality`, `aec`, `aec_value`, `agc`, `agc_gain`, `awb`, `wb_mode`, `brightness`, `contrast`, `saturation`, `ae_level`, `hmirror`, `vflip`) via `/control` without changing `control_state.role`.
  - When restoring from `KCFG` flash at boot (`ProvStore::load`):
    - If `FLAG_CAMERA_SETTINGS_VALID` is set, restore `control_state` from `SavedCameraSettings` AND set `control_state.role = loaded.camera_role()`.
    - If `FLAG_CAMERA_SETTINGS_VALID` is clear (e.g. role chosen during `/setup` `POST /setup` before any `/control` save), initialize `control_state` from `CameraControlState::for_role(loaded.camera_role())`.

### 5.2 Extended Sensor Controls (`crates/klipper-cam-fw/src/http.rs` & `main.rs`)

1. **Widen JPEG `quality` clamp from `4..=63` to `2..=63`**:
   - Update `apply_control_var("quality", val)` validation, `to_saved_settings()`, `from_saved_settings()`, and `/panel` slider min from `4` to `2`. (`Ov2640::set_quality` already accepts `0..=63`; `QS = 2..3` avoids occasional `QS = 0..1` internal `OV2640` JPEG FIFO stalls while eliminating `8x8` block artifacts.)
2. **Add manual lock fields to `CameraControlState` and `CameraControlApplier`**:
   - Note on wire packing: `SavedCameraSettings::to_bytes()` (`crates/esp32-cam-hal/src/settings_store.rs` lines `139-158`) already packs `wb_mode` at byte `10`, `aec_value` (`u16` LE) at bytes `12..=13`, and `agc_gain` at byte `14` inside `CAM_SETTINGS_PACKED_LEN = 18`, and `CameraStatus::new()` already defaults to `aec_value = 300`, `agc_gain = 0`, `wb_mode = 0`. Zero changes are needed in `esp32-cam-hal` or `esp32-cam-types`.
   - `aec_value: i32` (`0..=1200`, default `300`; serialized into `SavedCameraSettings.status.aec_value: u16`).
   - `agc_gain: i32` (`0..=30`, default `0`; serialized into `SavedCameraSettings.status.agc_gain: u8`).
   - `wb_mode: i32` (`0..=4`, default `0` = Auto, `1` = Sunny, `2` = Cloudy, `3` = Office, `4` = Home; serialized into `SavedCameraSettings.status.wb_mode: u8`).
   - Add `apply_aec_value(&mut self, val: i32)`, `apply_agc_gain(&mut self, val: i32)`, and `apply_wb_mode(&mut self, val: i32)` to `CameraControlApplier`, wired directly to `Ov2640::set_aec_value`, `Ov2640::set_agc_gain`, and `Ov2640::set_wb_mode` in `main.rs` (and `MockCameraControlApplier` in `http.rs` tests).
   - **Ordering invariant in `apply_camera_control_diff`**: Apply `aec` (auto/manual toggle) *before* `aec_value` (manual shutter rows when `!desired.aec`), apply `agc` *before* `agc_gain` (manual gain index when `!desired.agc`), and apply `awb` *before* `wb_mode` so `OV2640` auto loops never overwrite manual register values.
3. **JSON & Web Panel Updates (`http.rs`)**:
   - Raise `CONTROL_JSON_BUF_LEN` from `384` to `512` bytes.
   - `format_control_json` / `write_control_json_to` appends `"role":<0..2>,"role_label":"<label>","aec_value":<0..1200>,"agc_gain":<0..30>,"wb_mode":<0..4>`.
   - `TelemetrySnapshot` and `format_status_json` (`GET /status`) include `"role":"<label>"` (default `"balanced_hd"`).
   - **[Builder Call 2]** `KLIPPER_CONTROL_PANEL_HTML` (`GET /panel`) adds a `Role` `<select>` (`Balanced HD (1280x720)`, `High-FPS Live Stream (640x480)`, `Timelapse Still (1600x1200, Stream Off)`), updates the `Quality` slider minimum to `2`, and exposes `WB Mode` (`0..4`), `Manual Exposure` (`aec_value` `0..1200`), and `Manual Gain` (`agc_gain` `0..30`) controls. When `role == 2` (`TimelapseStill`), the `/panel` JS automatically switches preview mode to `/snapshot`, disables the `Live Stream (:81)` button, and suppresses `:81/stream` reconnect retries so an open browser tab never polls Port 81 with `503` errors.
   - **[Builder Call 3]** Setup Portal (`GET /setup` HTML + `POST /setup` form parser `parse_setup_post_config` in `http.rs`, shared across SoftAP and STA): accepts an optional `role` form field (`0`, `1`, `2`, or label `"balanced_hd"` / `"high_fps_stream"` / `"timelapse_still"`). When `POST /setup` runs in STA mode with `role` omitted, `handle_setup_post` preserves the board's existing `camera_role` and `SavedCameraSettings` from `KCFG` (defaulting to `BalancedHd` on unprovisioned flash). When `role` is explicitly supplied in `POST /setup`, `ProvisionedConfig` saves the chosen `camera_role` (preserving existing `SavedCameraSettings` only if the role did not change, or clearing stale settings so the new role's preset applies cleanly on reboot).

### 5.3 `KCFG` Flash Persistence (`crates/klipper-cam-fw/src/prov_store.rs`)

- Reserve byte `219` of the `256`-byte `KCFG` v1 record:
  - `pub const OFF_CAMERA_ROLE: usize = OFF_CAMERA_SETTINGS + SAVED_CAMERA_SETTINGS_BYTES;` (`219`).
  - `const OFF_RESERVED_TAIL: usize = OFF_CAMERA_ROLE + 1;` (`220..252`, `32` bytes verified all-zero on decode).
  - Byte `219` holds `CameraRole as u8` (`0`, `1`, or `2`). Any value `> 2` returns `Err(ProvStoreError::ReadbackMismatch)` (or record rejection during sector scan, falling back to the alternate sector just like non-zero reserved tail bytes do today).
- `ProvisionedConfig` adds `camera_role: CameraRole` (with `camera_role(&self) -> CameraRole` and `with_camera_role(self, role: CameraRole) -> Self`).
- `ProvStore::save_camera_settings` preserves the existing `camera_role` when updating settings, and a new `ProvStore::save_camera_role_and_settings(flash, fallback_cfg, role, settings)` atomically updates both `camera_role` and `SavedCameraSettings` in one inactive-sector write + 256-byte CRC32 readback.
- `POST /control?save=1` calls `ProvStore::save_camera_role_and_settings(..., self.control_state.role, Some(self.control_state.to_saved_settings()))`.
- `POST /control/reset` calls `ProvStore::save_camera_role_and_settings(..., CameraRole::BalancedHd, None)` and resets `self.control_state = CameraControlState::new_default()`.

### 5.4 PSRAM & Core 1 `I2S0` DMA Frame Capacity (`crates/klipper-cam-fw/src/main.rs`)

- Define `const PSRAM_JPEG_SLOT_BYTES: usize = 512 * 1024;` (`524,288 B`).
- Update `REQUIRED_PSRAM_BYTES` from `1_464 * 1024` to `2_616 * 1024` (`1,464 + 3 * (512 - 128) = 2,616 KiB`), leaving `~1,360 KiB` (`1.33 MiB`) free on a `4 MiB` `ESP32-WROVER`.
- Carve `jpeg_slot_a`, `jpeg_slot_b`, and `jpeg_slot_c` at `PSRAM_JPEG_SLOT_BYTES` (`512 KiB`) each.
- Replace all three `128 * 1024` Core 1 `I2S0` DMA frame bounds (`core1_accept_chunk` line 3356, `DmaSizeConfig.image_size` line 3473, and tail-drain guard line 3739) with `PSRAM_JPEG_SLOT_BYTES`.

### 5.5 Port 81 Stream Shutoff in `TimelapseStill` (`http.rs` & `main.rs`)

- Helper `CameraRole::is_stream_enabled(self) -> bool` returns `false` for `CameraRole::TimelapseStill` and `true` otherwise.
- In `http.rs`:
  - `KlipperCamServer::handle_raw_request(ServerPort::Stream, ...)` and Port 80 `GET /?action=stream` check `self.control_state.role.is_stream_enabled()`. When `false`, both return `503 Service Unavailable` (`Connection: close`, body `"503 Stream disabled in timelapse_still role\n"`).
- In `main.rs` (Xtensa Port 81 loop):
  - At the start of the Port 81 section, if `!runtime.server.control_state.role.is_stream_enabled()` and `p81_stream_owner` is `Some(owner)`, immediately abort `tcp81_handles[owner]`, unpin `p81_pinned_slot`, reset `p81_states[owner]`, and store `false` to `stream_active_flag`.
  - When a new HTTP request parses on Port 81 while `!runtime.server.control_state.role.is_stream_enabled()`, write the `503 Service Unavailable` response into `p81_hdr_buf`, enqueue it to `sock81`, and transition `st.closing = true` without starting an MJPEG session.

### 5.6 Non-Blocking Fresh Post-Request `/snapshot` in `TimelapseStill` (`http.rs` & `main.rs`)

- **Why**: In `BalancedHd` and `HighFpsStream`, `GET /snapshot` serves the latest cached slot in `0 ms`. In `TimelapseStill`, `moonraker-timelapse` sends `GET /snapshot` right after `TIMELAPSE_TAKE_FRAME` parks the print head; the cached slot in `TripleFrameBuffer` was exposed `0-80 ms` *earlier* while the toolhead was still moving!
- **Pure-Rust State Machine (`FreshSnapshotWait`, unit-tested on host in `http.rs` or `frame_buffer.rs`)**:
  - Constants: `pub const SNAPSHOT_FRESH_WAIT_MAX_MS: u64 = 400;` (covers up to 5 `UXGA` `80 ms` frame periods; if a control change was just applied or `dirty == true`, wait for at least `+2` frame sequences so the `OV2640` DSP settles cleanly).
  - Fields on `Port80WorkerState` (via embedded `fresh_snap_wait: Option<FreshSnapshotWait>`):
    - `min_frame_seq: u64` (`current_seq.saturating_add(1)`, or `current_seq.saturating_add(2)` if `control_state.dirty`)
    - `deadline_ms: u64` (`now_u64.saturating_add(SNAPSHOT_FRESH_WAIT_MAX_MS)`)
  - Lifecycle on Port 80 (`main.rs`):
    1. When `is_snapshot_req` finishes HTTP header parsing:
       - If `runtime.server.control_state.role != CameraRole::TimelapseStill`, execute the existing instant pin + zero-copy send path immediately.
       - If `runtime.server.control_state.role == CameraRole::TimelapseStill`, arm `st.fresh_snap_wait = Some(FreshSnapshotWait::arm(triple_fb.frame_seq(), runtime.server.control_state.dirty, now_u64))` and leave `st.req_len = 0` so no second request is parsed while waiting.
    2. On each non-blocking Port 80 socket tick where `st.fresh_snap_wait` is `Some(wait)`:
       - Promote ready frames (`let _ = triple_fb.promote_ready_to_active();`; if `!CORE1_ACTIVE && ov2640_dma_ok`, trigger one fallback `capture_live_hd_jpeg_with_diag`).
       - If `wait.is_satisfied(triple_fb.frame_seq(), now_u64)` (`frame_seq >= min_frame_seq || now_u64 >= deadline_ms`), clear `st.fresh_snap_wait = None` and run the exact same zero-copy snapshot pin + `write_snapshot_headers_only` + `enqueue_hdr_and_payload_zero_copy` helper!

## 6. Builder Decisions (Left to Implementation)

- Exact internal helper decomposition across `http.rs`, `prov_store.rs`, `frame_buffer.rs`, and `main.rs` to keep every modified or new function strictly `<= 60` formatted lines (`R4-2`) with `>= 2` assertions per function (`R5-1`) and zero warnings (`R10`).
- Compact HTML/CSS/JS layout in `KLIPPER_CONTROL_PANEL_HTML` and `/setup` portal HTML so static `.rodata` growth stays minimal (`< 2 KiB`).
- Exact unit-test matrix covering role transitions, `KCFG` v1 backward-compatible byte-219 round-trips, Port 81 `503` rejection in `TimelapseStill`, `quality` `2..=63` clamping, manual `aec_value`/`agc_gain`/`wb_mode` reconciliation order, and `FreshSnapshotWait` sequence/timeout progression.
