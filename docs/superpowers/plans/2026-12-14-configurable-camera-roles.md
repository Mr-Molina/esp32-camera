# Configurable Camera Roles Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build one `klipper-cam-fw` firmware image with flash-persisted, live-switchable roles (`BalancedHd`, `HighFpsStream`, `TimelapseStill`), `512 KiB` PSRAM JPEG slots, manual exposure/gain/WB locks, Port 81 shutoff, and fresh post-request timelapse snapshots.

**Architecture:** Extract pure `#![no_std]` role presets and the non-blocking `FreshSnapshotWait` state machine into `crates/klipper-cam-fw/src/camera_role.rs`. Persist `CameraRole` at backward-compatible byte `219` of the `256`-byte `KCFG` flash record (`prov_store.rs`), expose role presets and `QS 2..=63` + manual `aec_value`/`agc_gain`/`wb_mode` locks on Port 80 (`/control`, `/status`, `/panel`, `POST /setup`), and wire `3 x 512 KiB` PSRAM/DMA buffers plus Port 81 shutoff and Port 80 fresh-frame waits in `main.rs`.

**Tech Stack:** Bare-metal `#![no_std]` Rust (`1.99.1` host / `+esp` Xtensa `xtensa-esp32-none-elf`), `OV2640` SCCB driver (`esp32-cam-sensors`), `smoltcp` TCP sockets, dual-sector CRC32 NOR flash store (`prov_store`).

**Spec:** `docs/superpowers/specs/2026-12-14-configurable-camera-roles-design.md`

## Global Constraints

- Pure-Rust workspace: add zero `.py`, `.sh`, `.c`, `.cpp`, `.h`, or `.S` files (`cargo xtask verify-pure-rust --allow-phase1` must exit `0`).
- Branch & git policy (`CLAUDE.md`): work on `master`, pass `--locked` on host Cargo commands, and run `git commit` or `git push` only when the user explicitly asks.
- Hardware & LAN safety (`CLAUDE.md`): never touch `/dev/ttyUSB0`, `/dev/ttyUSB1`, `172.22.1.15`, or `172.22.1.55` (`espflash`, `ota-deploy` live, serial) without explicit user approval.
- Cold-boot invariant (`Invariant 70`): perform zero NOR flash reads before `wifi_driver.init`; keep PSRAM allocation identical (`3 x 512 KiB` frame slots, `REQUIRED_PSRAM_BYTES = 2_616 * 1024`) across all roles.
- Pinout invariant (`Invariant 71`): never drive `GPIO 4` (`CAM_PIN_D0` on `ESP32-WROVER-DEV`) as an output.
- Safety-critical Rust rules (`safety-critical-rust.md` `S-1..S-7`, `R1..R10`, `D-1..D-4`): every new or changed non-test function must stay `<= 60` formatted lines (`R4-2`), use bounded loops (`R2`), avoid panics/`unwrap`/`expect` (`R1-5`, `R7-3`), allocate zero post-init heap memory (`R3`), and carry `>= 2` `ensure` assertions per function file-average (`R5-1`). Stop and obtain written user approval (`D-1..D-4`) before writing or modifying any non-test function that requires a deviation (such as `#[cfg(target_arch = "xtensa")]` `R8-8`, raw pointers/`unsafe` `R9-1..R9-2`, or pre-existing file-wide `R5-1` ratios in large legacy files).
- Firmware binary size gate: `klipper-cam-fw` image must remain `<= 0x1B0000` (`1,769,472 B`).

## Review Focus

- Legacy `KCFG` v1 flash record (`byte[219] == 0`, `FLAG_CAMERA_SETTINGS_VALID` set): `ProvStore::load` must decode `CameraRole::BalancedHd` and retain existing saved `1280x720` camera settings without CRC mismatch (`Task 2`).
- Corrupt role byte (`byte[219] == 3` or `0xFF`) with valid outer CRC32 in one flash sector: `ProvStore::load` must reject the corrupt sector and fall back to the valid alternate sector (`Task 2`).
- Toggling `aec` (`true -> false`) or `agc` (`true -> false`) when `desired.aec_value == last_applied.aec_value` (`300`) or `desired.agc_gain == last_applied.agc_gain` (`0`): `apply_camera_control_diff` must disable the auto loop first and force-reapply the manual `aec_value` / `agc_gain` register so `OV2640` does not keep the last auto-chosen exposure or gain (`Task 3`).
- STA `POST /setup` form update when `role` is omitted vs changed on an active `TimelapseStill` board: omitting `role` must preserve `CameraRole::TimelapseStill` and saved manual locks in `KCFG`, whereas posting `role=1` must switch to `HighFpsStream` and clear stale `1600x1200` `SavedCameraSettings` (`Task 4`).
- `FreshSnapshotWait` near `u64::MAX` sequence wrap or during a stalled sensor (`0` new frames for `400 ms`): `FreshSnapshotWait::is_satisfied` must never fire early from integer wraparound and must release deterministically at `now_ms >= deadline_ms` (`Task 1`).

---

### Task 1: `CameraRole` and `FreshSnapshotWait` Domain Module

**Files:**
- Create: `crates/klipper-cam-fw/src/camera_role.rs`
- Modify: `crates/klipper-cam-fw/src/lib.rs:22-118`

**Interfaces:**
- Consumes: `esp32_cam_types::{CameraError, FrameSize}`
- Produces:
  - `pub const MIN_JPEG_QUALITY: i32 = 2;`
  - `pub const MAX_JPEG_QUALITY: i32 = 63;`
  - `pub const SNAPSHOT_FRESH_WAIT_MAX_MS: u64 = 400;`
  - `#[repr(u8)] pub enum CameraRole { BalancedHd = 0, HighFpsStream = 1, TimelapseStill = 2 }`
  - `CameraRole::from_u8(val: u8) -> Result<Self, CameraError>`
  - `CameraRole::from_control_val(val: isize) -> Result<Self, CameraError>`
  - `CameraRole::from_form_bytes(raw: &[u8]) -> Result<Self, CameraError>`
  - `CameraRole::as_u8(self) -> u8`
  - `CameraRole::label(self) -> &'static str`
  - `CameraRole::is_stream_enabled(self) -> bool`
  - `CameraRole::requires_fresh_snapshot(self) -> bool`
  - `CameraRole::preset_framesize(self) -> FrameSize`
  - `CameraRole::preset_quality(self) -> i32`
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub struct FreshSnapshotWait { min_frame_seq: u64, deadline_ms: u64 }`
  - `FreshSnapshotWait::arm(current_seq: u64, control_dirty: bool, now_ms: u64) -> Result<Self, CameraError>`
  - `FreshSnapshotWait::is_satisfied(&self, current_seq: u64, now_ms: u64) -> Result<bool, CameraError>`

- [ ] **Step 1: Write the failing unit tests in `crates/klipper-cam-fw/src/camera_role.rs`**

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_camera_role_presets_and_wire_conversions() {
        assert_eq!(CameraRole::from_u8(0), Ok(CameraRole::BalancedHd));
        assert_eq!(CameraRole::from_u8(1), Ok(CameraRole::HighFpsStream));
        assert_eq!(CameraRole::from_u8(2), Ok(CameraRole::TimelapseStill));
        assert_eq!(CameraRole::from_u8(3), Err(CameraError::InvalidArg));

        assert_eq!(CameraRole::from_form_bytes(b"0"), Ok(CameraRole::BalancedHd));
        assert_eq!(CameraRole::from_form_bytes(b"high_fps_stream"), Ok(CameraRole::HighFpsStream));
        assert_eq!(CameraRole::from_form_bytes(b"timelapse_still"), Ok(CameraRole::TimelapseStill));
        assert_eq!(CameraRole::from_form_bytes(b"bogus"), Err(CameraError::InvalidArg));

        assert_eq!(CameraRole::BalancedHd.preset_framesize(), FrameSize::Hd);
        assert_eq!(CameraRole::BalancedHd.preset_quality(), 12);
        assert!(CameraRole::BalancedHd.is_stream_enabled());
        assert!(!CameraRole::BalancedHd.requires_fresh_snapshot());

        assert_eq!(CameraRole::HighFpsStream.preset_framesize(), FrameSize::Vga);
        assert_eq!(CameraRole::HighFpsStream.preset_quality(), 14);
        assert!(CameraRole::HighFpsStream.is_stream_enabled());

        assert_eq!(CameraRole::TimelapseStill.preset_framesize(), FrameSize::Uxga);
        assert_eq!(CameraRole::TimelapseStill.preset_quality(), 3);
        assert!(!CameraRole::TimelapseStill.is_stream_enabled());
        assert!(CameraRole::TimelapseStill.requires_fresh_snapshot());
    }

    #[test]
    fn test_fresh_snapshot_wait_progression_dirty_settle_and_u64_max_saturation() {
        let clean = FreshSnapshotWait::arm(10, false, 1_000).unwrap();
        assert_eq!(clean.is_satisfied(10, 1_050), Ok(false));
        assert_eq!(clean.is_satisfied(11, 1_080), Ok(true));

        let dirty = FreshSnapshotWait::arm(10, true, 1_000).unwrap();
        assert_eq!(dirty.is_satisfied(11, 1_080), Ok(false));
        assert_eq!(dirty.is_satisfied(12, 1_160), Ok(true));

        // Sensor stall unblocks deterministically at +400 ms deadline.
        assert_eq!(dirty.is_satisfied(10, 1_399), Ok(false));
        assert_eq!(dirty.is_satisfied(10, 1_400), Ok(true));

        // Near u64::MAX must saturate instead of wrapping to 0 and firing early.
        let near_max = FreshSnapshotWait::arm(u64::MAX, false, 5_000).unwrap();
        assert_eq!(near_max.is_satisfied(u64::MAX - 1, 5_100), Ok(false));
        assert_eq!(near_max.is_satisfied(u64::MAX - 1, 5_400), Ok(true));
    }
}
```

- [ ] **Step 2: Export `camera_role` in `crates/klipper-cam-fw/src/lib.rs` and verify tests fail before implementation**

Run: `cargo test -p klipper-cam-fw --lib camera_role --locked`
Expected: FAIL (missing `CameraRole` and `FreshSnapshotWait` definitions).

- [ ] **Step 3: Implement `crates/klipper-cam-fw/src/camera_role.rs` obeying `R1..R10` (`#![forbid(unsafe_code)]`, `<= 60`-line functions, `>= 2.0` `ensure_role` assertions/fn)**

Implement `CameraRole` (`#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]` with `#[default] BalancedHd = 0`) and `FreshSnapshotWait` (`min_frame_seq = current_seq.saturating_add(step)` where `step = if control_dirty { 2 } else { 1 }`, `deadline_ms = now_ms.saturating_add(SNAPSHOT_FRESH_WAIT_MAX_MS)`). Re-export `CameraRole`, `FreshSnapshotWait`, `MIN_JPEG_QUALITY`, `MAX_JPEG_QUALITY`, and `SNAPSHOT_FRESH_WAIT_MAX_MS` from `crates/klipper-cam-fw/src/lib.rs`.

- [ ] **Step 4: Run `camera_role` unit tests and Clippy**

Run: `cargo test -p klipper-cam-fw --lib camera_role --locked && cargo clippy -p klipper-cam-fw --all-targets --locked -- -D warnings`
Expected: PASS with `0` warnings.

---

### Task 2: `KCFG` Byte-219 `CameraRole` Flash Persistence

**Files:**
- Modify: `crates/klipper-cam-fw/src/prov_store.rs:51-107,331-490,630-693,760-860`
- Modify: `crates/klipper-cam-fw/src/lib.rs:102-106`

**Interfaces:**
- Consumes: `crate::camera_role::CameraRole`
- Produces:
  - `pub const OFF_CAMERA_ROLE: usize = 219;`
  - `ProvisionedConfig::camera_role(&self) -> CameraRole`
  - `ProvisionedConfig::set_camera_role(&mut self, role: CameraRole)`
  - `ProvisionedConfig::with_camera_role(self, role: CameraRole) -> Self`
  - `ProvStore::save_camera_role_and_settings<F: OtaFlashStorage>(flash: &mut F, fallback_cfg: &KlipperCamConfig, role: CameraRole, settings: Option<SavedCameraSettings>) -> Result<bool, ProvStoreError>`

- [ ] **Step 1: Check `safety-critical-rust.md` compliance on functions to change in `prov_store.rs` (`D-1..D-4` gate if any touched function has a pre-existing file-level constraint)**

Inspect `encode_record`, `decode_record`, and `ProvStore::save_camera_settings` in `crates/klipper-cam-fw/src/prov_store.rs`. Keep every new/modified function `<= 60` lines with `ensure_prov` assertions; if any pre-existing file-wide metric (`C-6` / `C-12`) requires a deviation, stop and request user approval per `D-1..D-4` before editing.

- [ ] **Step 2: Write failing persistence tests in `crates/klipper-cam-fw/src/prov_store.rs`**

Add three tests to `prov_store::tests`:
1. `test_kcfg_v1_legacy_zero_byte_219_decodes_balanced_hd_and_preserves_settings`: writes a v1 `KCFG` record with byte `219 == 0` and valid `SavedCameraSettings`, then asserts `ProvStore::load(&mut flash)` returns `camera_role() == CameraRole::BalancedHd` and intact `camera_settings()`.
2. `test_kcfg_corrupt_role_byte_219_falls_back_to_alternate_sector`: writes `seq = 1` (`HighFpsStream`) in Sector A and `seq = 2` in Sector B with `byte[219] = 3` and recomputed outer CRC32, then asserts `ProvStore::load(&mut flash)` rejects Sector B and returns Sector A (`HighFpsStream`).
3. `test_save_camera_role_and_settings_round_trip_and_preserve_on_save_camera_settings`: saves `CameraRole::TimelapseStill` + manual `SavedCameraSettings` (`aec_value = 450`, `agc_gain = 0`, `wb_mode = 3`), verifies `ProvStore::save_camera_settings` preserves `TimelapseStill`, and verifies reset to `(CameraRole::BalancedHd, None)`.

- [ ] **Step 3: Run `prov_store` tests to confirm failure**

Run: `cargo test -p klipper-cam-fw --lib prov_store --locked`
Expected: FAIL (missing `OFF_CAMERA_ROLE`, `camera_role`, and `save_camera_role_and_settings`).

- [ ] **Step 4: Implement byte-219 `CameraRole` encoding, decoding, and `save_camera_role_and_settings` in `crates/klipper-cam-fw/src/prov_store.rs`**

Set `pub const OFF_CAMERA_ROLE: usize = OFF_CAMERA_SETTINGS + SAVED_CAMERA_SETTINGS_BYTES;` (`219`) and `const OFF_RESERVED_TAIL: usize = OFF_CAMERA_ROLE + 1;` (`220..252` verified all-zero in `decode_record`). Encode `cfg.camera_role.as_u8()` at `buf[OFF_CAMERA_ROLE]`, decode via `CameraRole::from_u8(buf[OFF_CAMERA_ROLE]).ok()?`, and re-export `OFF_CAMERA_ROLE` from `lib.rs`.

- [ ] **Step 5: Run `prov_store` tests and Clippy**

Run: `cargo test -p klipper-cam-fw --lib prov_store --locked && cargo clippy -p klipper-cam-fw --all-targets --locked -- -D warnings`
Expected: PASS with `0` warnings.

---

### Task 3: Role Presets, `QS 2..=63`, Manual Sensor Locks, and Port 81 `503` Gate

**Files:**
- Modify: `crates/klipper-cam-fw/src/http.rs:76,1015-1055,1270-1310,1328-1564,1627-1673,2670-2752,2908-3065,3399-3445`

**Interfaces:**
- Consumes: `CameraRole`, `MIN_JPEG_QUALITY`, `MAX_JPEG_QUALITY`, `ProvStore::save_camera_role_and_settings`
- Produces:
  - `pub const CONTROL_JSON_BUF_LEN: usize = 512;`
  - `TelemetrySnapshot.role: &'a str` (serialized in `GET /status` JSON as `"role":"balanced_hd"|"high_fps_stream"|"timelapse_still"`)
  - `CameraControlState` fields: `pub role: CameraRole`, `pub aec_value: i32`, `pub agc_gain: i32`, `pub wb_mode: i32`, `pub manual_aec_needs_reapply: bool`, `pub manual_agc_needs_reapply: bool`
  - `CameraControlState::for_role(role: CameraRole) -> Self`
  - `CameraControlState::apply_role_preset(&mut self, role: CameraRole)`
  - `CameraControlState::from_saved_settings_with_role(saved: &SavedCameraSettings, role: CameraRole) -> Self`
  - `CameraControlApplier::apply_aec_value(&mut self, val: i32) -> Result<(), CameraError>`
  - `CameraControlApplier::apply_agc_gain(&mut self, val: i32) -> Result<(), CameraError>`
  - `CameraControlApplier::apply_wb_mode(&mut self, val: i32) -> Result<(), CameraError>`
  - `pub const STREAM_DISABLED_503_BODY: &str = "503 Stream disabled in timelapse_still role\n";`

- [ ] **Step 1: Write failing HTTP unit tests in `crates/klipper-cam-fw/src/http.rs`**

Add tests covering:
1. `test_role_preset_transitions_and_manual_overrides`: `POST /control?var=role&val=2` sets `TimelapseStill` (`Uxga`, `quality=3`, `agc=false`, `agc_gain=0`), subsequent `var=aec&val=0`, `var=aec_value&val=480`, `var=wb_mode&val=3`, `var=quality&val=2` succeed while keeping `role == TimelapseStill`, and switching to `var=role&val=1` (`HighFpsStream`) restores `Vga`, `quality=14`, `aec=true`, `agc=true`, `awb=true`.
2. `test_apply_camera_control_diff_auto_to_manual_forces_aec_value_and_agc_gain_reapply`: starting from `aec=true, aec_value=300, agc=true, agc_gain=0`, toggling `desired.aec = false` and `desired.agc = false` (without changing `300` or `0`) calls `apply_aec(false)` *before* `apply_aec_value(300)` and `apply_agc(false)` *before* `apply_agc_gain(0)` on `MockCameraControlApplier`.
3. `test_control_save_and_reset_persist_role_and_manual_locks_in_kcfg`: `POST /control?var=role&val=2&save=1` followed by `POST /control?var=aec_value&val=500&save=1` persists `(TimelapseStill, aec_value=500)` in `MockNorFlash`; `POST /control/reset` restores `(BalancedHd, None)`.
4. `test_port81_stream_and_port80_action_stream_return_503_in_timelapse_still`: when `control_state.role == CameraRole::TimelapseStill`, `ServerPort::Stream` `GET /stream` and `ServerPort::Control` `GET /?action=stream` return `HTTP/1.1 503 Service Unavailable` with `STREAM_DISABLED_503_BODY`.
5. `test_format_control_json_and_status_json_include_role_and_manual_fields`: verifies worst-case JSON fits in `CONTROL_JSON_BUF_LEN` (`512`) and `STATUS_JSON_BUF_LEN` (`1536`).

- [ ] **Step 2: Run the new HTTP unit tests to confirm failure**

Run: `cargo test -p klipper-cam-fw --lib http::tests::test_role_ --locked`
Expected: FAIL (missing role/manual fields and `503` gate).

- [ ] **Step 3: Check `D-1..D-4` compliance on `http.rs` functions and implement `CameraControlState`, `apply_camera_control_diff`, JSON serializers, `/control`, and Port 81 `503` gate**

Split `apply_camera_control_diff` and `apply_control_var` into `<= 60`-line helpers (`R4-5`) with `ensure_ctrl` / `ensure_http` checks. Widen `quality` validation to `MIN_JPEG_QUALITY..=MAX_JPEG_QUALITY` (`2..=63`), add `role` (`0..=2`), `aec_value` (`0..=1200`), `agc_gain` (`0..=30`), and `wb_mode` (`0..=4`), order `apply_camera_control_diff` so `awb -> wb_mode`, `agc -> agc_gain` (forced when `agc` transitions `true -> false` or `manual_agc_needs_reapply`), and `aec -> aec_value` (forced when `aec` transitions `true -> false` or `manual_aec_needs_reapply`), and return `503` on Port 81 `/stream` and Port 80 `/?action=stream` when `!role.is_stream_enabled()`.

- [ ] **Step 4: Run all `http` unit tests and Clippy**

Run: `cargo test -p klipper-cam-fw --lib http --locked && cargo clippy -p klipper-cam-fw --all-targets --locked -- -D warnings`
Expected: PASS with `0` warnings.

---

### Task 4: Setup Portal Optional `role` Field and `/panel` `TimelapseStill` UI

**Files:**
- Modify: `crates/klipper-cam-fw/src/http.rs:1677-1744,3350-3397,3694-3760,4017-4190`

**Interfaces:**
- Consumes: `CameraRole::from_form_bytes`, `ProvStore::load`, `ProvisionedConfig::with_camera_role`, `ProvisionedConfig::with_camera_settings`
- Produces:
  - Optional `role` form parameter (`0|1|2|balanced_hd|high_fps_stream|timelapse_still`) in `POST /setup` (SoftAP and STA)
  - Updated `SETUP_FORM_SHARED_REST` / `SETUP_STA_HTML_TAIL` (`Camera Role` `<select name="role">`)
  - Updated `KLIPPER_CONTROL_PANEL_HTML` (`Role` `<select>`, `Quality` min `2`, `WB Mode` `0..4`, `Manual Exposure` `0..1200`, `Manual Gain` `0..30`, automatic `/snapshot` preview + disabled `:81` button/retries when `role == 2`)

- [ ] **Step 1: Write failing setup and panel unit tests in `crates/klipper-cam-fw/src/http.rs`**

Add tests covering:
1. `test_setup_post_optional_role_preserves_kcfg_when_omitted_and_clears_stale_settings_when_changed`: seeds `MockNorFlash` with `TimelapseStill` + saved `Uxga` settings (`aec_value = 420`); verifies STA `POST /setup` without `role` keeps `TimelapseStill` and `aec_value = 420`, while STA `POST /setup` with `&role=1` saves `HighFpsStream` and clears `camera_settings()` to `None`; also verifies SoftAP `POST /setup` with `&role=2` persists `TimelapseStill` and rejects `&role=9` with `400 Bad Request`.
2. `test_panel_and_setup_html_expose_role_controls_and_timelapse_preview_guard`: asserts `KLIPPER_CONTROL_PANEL_HTML` contains `id="role"`, `['quality','Quality',2,63,12]`, `aec_value`, `agc_gain`, `wb_mode`, and disables `:81/stream` retries when `c.role===2`, and `GET /setup` HTML contains `name="role"`.

- [ ] **Step 2: Run the setup/panel tests to confirm failure**

Run: `cargo test -p klipper-cam-fw --lib http::tests::test_setup_post_optional_role --locked`
Expected: FAIL (`POST /setup` rejects unknown `'role'` form parameter).

- [ ] **Step 3: Implement `POST /setup` optional `role` parsing/preservation and compact `/setup` + `/panel` HTML updates**

Refactor `parse_setup_post_config` into `<= 60`-line helpers returning `(ProvisionedConfig, Option<CameraRole>)`. In `handle_setup_post` (STA), load existing `ProvStore::load(flash)`: if `explicit_role` is `None`, preserve `existing_role` and `existing_settings`; if `Some(new_role)`, set `camera_role = new_role` and keep `existing_settings` only when `Some(new_role) == existing.map(|c| c.camera_role())`. Keep total `.rodata` HTML additions `< 2 KiB`.

- [ ] **Step 4: Run all `klipper-cam-fw` library tests and Clippy**

Run: `cargo test -p klipper-cam-fw --lib --locked && cargo clippy -p klipper-cam-fw --all-targets --locked -- -D warnings`
Expected: PASS with `0` warnings.

---

### Task 5: Xtensa `512 KiB` PSRAM/DMA Slots, Port 81 Shutoff, Fresh `/snapshot` Wait, and Full Verification Gates

**Files:**
- Modify: `crates/klipper-cam-fw/src/main.rs:2912-2956,3345-3374,3465-3475,3727-3750,4074-4175,5220-5290,6490-6585,6800-7045,7340-7360,7536-7575`

**Interfaces:**
- Consumes: `CameraRole`, `FreshSnapshotWait`, `STREAM_DISABLED_503_BODY`, `CameraControlState::for_role`, `CameraControlState::from_saved_settings_with_role`, `CameraControlApplier::{apply_aec_value, apply_agc_gain, apply_wb_mode}`
- Produces:
  - `const PSRAM_JPEG_SLOT_BYTES: usize = 512 * 1024;`
  - `const REQUIRED_PSRAM_BYTES: usize = 2_616 * 1024;`
  - Xtensa `Ov2640` `CameraControlApplier` wiring for `aec_value`, `agc_gain`, and `wb_mode`
  - Boot-time `KCFG` `CameraRole` + `SavedCameraSettings` restoration into `FirmwareRuntime`
  - Port 81 active-stream abort and new-request `503` response when `!role.is_stream_enabled()`
  - Port 80 non-blocking `FreshSnapshotWait` progression before zero-copy `/snapshot` send when `role.requires_fresh_snapshot()`

- [ ] **Step 1: Audit `main.rs` target functions against `safety-critical-rust.md` and obtain `D-1..D-4` user approval if any modified function carries `#[cfg(target_arch = "xtensa")]` (`R8-8`), `unsafe` (`R9-1`), or `> 60` lines (`R4-2`)**

Extract pure host-testable helper functions wherever possible (`<= 60` lines, zero `unsafe`). For Xtensa-gated wiring functions in `main.rs` that require `#[cfg(target_arch = "xtensa")]` (`R8-8`) or touch existing `init_psram_and_run_hil` / `run_post_wifi_server_loop`, stop and present the exact rule ID, file/function names, cause, and safety preservation per `D-1..D-4` before applying edits.

- [ ] **Step 2: Write host unit tests in `crates/klipper-cam-fw/src/main.rs` for boot role restoration and `PSRAM_JPEG_SLOT_BYTES` budget**

Add host unit tests verifying:
1. `apply_loaded_camera_role_and_settings` initializes `CameraControlState::for_role(role)` when `saved_settings` is `None`, and restores `from_saved_settings_with_role(&saved, role)` when `Some(saved)`.
2. `3 * PSRAM_JPEG_SLOT_BYTES` plus socket and Wi-Fi PSRAM allocations equals `REQUIRED_PSRAM_BYTES` (`2_616 * 1024`) and leaves `> 1_200 * 1024` bytes free inside `4 * 1024 * 1024` (`4 MiB` PSRAM).

- [ ] **Step 3: Implement `PSRAM_JPEG_SLOT_BYTES` (`512 KiB`), `Ov2640` manual control appliers, Port 81 `TimelapseStill` abort/`503`, and Port 80 non-blocking `FreshSnapshotWait` in `crates/klipper-cam-fw/src/main.rs`**

Wire `PSRAM_JPEG_SLOT_BYTES` into `core1_accept_chunk`, `DmaSizeConfig.image_size`, tail-drain guard, and `jpeg_slot_a/b/c`. Add `fresh_snap_wait: Option<FreshSnapshotWait>` to `Port80WorkerState` so `TimelapseStill` `GET /snapshot` arms `FreshSnapshotWait::arm(triple_fb.frame_seq(), runtime.server.control_state.dirty, now_u64)` and streams zero-copy on the tick where `wait.is_satisfied(triple_fb.frame_seq(), now_u64)` returns `Ok(true)`.

- [ ] **Step 4: Run the full host, Miri, Xtensa, size-gate (`<= 0x1B0000`), and `safety-critical-rust.md` (`C-1..C-18`) verification suite (zero live hardware / LAN writes)**

Run:
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check
cargo +nightly miri test -p esp32-cam-ll -p esp32-cam-conversions -p esp32-cam-types -p esp32-cam-bootloader -p esp32-cam-rf-clock -p esp32-cam-wpa2 -p esp32-cam-wifi-mac
cargo +esp clippy --target xtensa-esp32-none-elf -Zbuild-std=core,alloc --workspace --release -- -D warnings
cargo +esp build --target xtensa-esp32-none-elf -Zbuild-std=core,alloc -p klipper-cam-fw --features provisioning-ap --release
cargo xtask build-bootloader
cargo xtask ota-deploy --stage-only --features provisioning-ap
cargo xtask verify-invariants
cargo xtask verify-pure-rust --allow-phase1
```
Expected: Every command exits `0`, `0` compiler/Clippy warnings, staged firmware `.bin` size `<= 1,769,472 B` (`0x1B0000`), and all `C-1..C-18` checks documented.
