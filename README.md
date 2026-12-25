# `esp32-camera` — Bare-Metal `#![no_std]` Rust Camera Driver & Klipper HD Streaming Firmware

A pure `#![no_std]` bare-metal Rust camera driver workspace and production Klipper 3D printer camera firmware (`klipper-cam-fw`) for the Espressif **ESP32** family (**ESP32**, **ESP32-S2**, **ESP32-S3**, and **ESP32-S31**).

Zero C, C++, Python, shell, or assembly source files remain in the repository (`cargo xtask verify-pure-rust` rejects them). All six core camera library crates (`types`, `sccb`, `sensors`, `conversions`, `hal`, plus `ll` non-MMIO/XCLK/backend paths) enforce `#![forbid(unsafe_code)]`, while `esp32-cam-ll` confines volatile MMIO and DMA ring code to audited blocks verified under Miri and Invariant 72 (`esp-idf @ 2ef4b3a`).

---

## Workspace Architecture (13 Crates)

### Core Camera Library & Firmware Crates

| Crate | Path | Safety Policy | Responsibility |
| :--- | :--- | :--- | :--- |
| **`esp32-cam-types`** | `crates/esp32-cam-types` | `#![forbid(unsafe_code)]` | Zero-dependency domain types: `PixelFormat`, `FrameSize` (`96x96` through `2560x1920`), `SensorId`, `CameraPid`, `CameraModel`, `CameraStatus`, `GainCeiling`, `AfMode`/`AfConfig`/`AfStatus`, `GrabMode`, `FbLocation`, and `CameraError`. |
| **`esp32-cam-sccb`** | `crates/esp32-cam-sccb` | `#![forbid(unsafe_code)]` | `SccbBus` trait, `EmbeddedHalSccb<I2C>` adapter over `embedded_hal::i2c::I2c` (8-bit and 16-bit addressing, bank switching, bitmask updates, batch tables), and deterministic `MockSccbBus`. |
| **`esp32-cam-sensors`** | `crates/esp32-cam-sensors` | `#![forbid(unsafe_code)]` | Complete `#![no_std]` drivers for **all 18 camera sensors** behind per-driver Cargo features (`SENS-22`), unified `CameraSensor` autofocus methods (`OV5640` MCU AF), `OV3640` standalone PR #870 support, `GC0308`/`GC2145` `GcWindowMode` + `gc-windowing-default`, and `detect_and_init()`. |
| **`esp32-cam-conversions`** | `crates/esp32-cam-conversions` | `#![forbid(unsafe_code)]` + Miri | Streaming zero-alloc `JpegOutputSink` / `encode_*_to_jpeg_cb` / `encode_frame_to_jpeg[_cb]` (with validated JPEG passthrough), `frame_to_rgb888[_with_options]`, `frame_to_bmp_with_options`, `Rgb565Order` (`BigEndian`/`LittleEndian`), `ColorOrder` (`Rgb`/`Bgr`), scaled baseline JPEG decode (`JpegScale::{None, Half, Quarter, Eighth}`), odd-width `YUV422` (`[y0, u]` + `v=128`), and SWAR `SOI`/`EOI` scanners. |
| **`esp32-cam-ll`** | `crates/esp32-cam-ll` | `#![deny(unsafe_op_in_unsafe_fn)]` + Miri + Invariant 72 | Multi-SoC `CameraLlBackend` + `SocCameraBackend` covering `ESP32` (`I2S0`), `ESP32-S2` (`I2S0`, 64-byte align), `ESP32-S3` (`LCD_CAM` + AHB `GDMA`, PR #868 PSRAM completeness, PR #873 XCLK detach), and `ESP32-S31` (`LCDCAM` + 8-byte `AxiDmaDesc` + `HP_SYS_CLKRST`, PR #872/#873); `XclkHardware`/`XclkController`; `CacheSync`/`AlignedCacheSync`; and PR #871 OV3660 padded EOI fallback (`find_jpeg_eoi_with_fallback`). |
| **`esp32-cam-hal`** | `crates/esp32-cam-hal` | `#![forbid(unsafe_code)]` | Type-state `CameraDriver` (`Uninitialized` -> `Initialized` -> `Streaming`), 7-API autofocus (`af_*`) + `MonotonicClock`, 26-field `SavedCameraSettings` (32-byte CRC32 codec) + `CameraSettingsStore`/`InMemorySettingsStore`, `reconfigure`, `set_psram_mode`, live Xtensa `start_streaming_with_ring`, `FramePool::take_timeout`, optional `alloc` `DynamicFramePool` (16-byte aligned), multi-SoC `TargetChip::{Esp32, Esp32S2, Esp32S3, Esp32S31}`, and `examples/take_picture.rs`. |
| **`klipper-cam-fw`** | `crates/klipper-cam-fw` | `#![deny(unsafe_code)]` in `lib.rs` | Production bare-metal Xtensa firmware (`esp-hal` + `esp32-cam-wifi-mac` + `smoltcp` + `esp-alloc` + `esp-storage`): Core 1 SPSC to `TripleFrameBuffer` in 40 MHz PSRAM, Port 80 HTTP control/snapshot/OTA/redirect server, Port 81 MJPEG streamer (`1280x720`), `KCFG` flash-persisted `/control` settings, dual-slot `otadata` rollback manager, and `--features ota-only` minimal recovery mode. |
| **`xtask`** | `crates/xtask` | Host CLI (`#![forbid(unsafe_code)]` gates) | Pure-Rust host automation: `verify-invariants` (Invariants 69–72 across ESP32/S2/S3/S31), `verify-pure-rust`, `build-bootloader`, `ota-deploy`, and `serial-passive`. |

### Separate Sibling Projects Hosted in Workspace

The two components below are developed in separate dedicated sibling projects and are excluded from camera-parity refactors:

- **`esp32-rust-bootloader`**: `crates/esp32-cam-bootloader` (pure-Rust 2nd-stage bootloader with `GPIO 16` pull-up, `otadata` selector, and MMU loader).
- **`esp32-wifi-mac-rs`**: `crates/esp32-cam-wifi-mac`, `crates/esp32-cam-wpa2`, `crates/esp32-cam-rf-clock`, and `crates/esp-wifi-sys-esp32-seam` (pure-Rust IEEE 802.11 STA MAC, WPA2-PSK supplicant, and RF/coex clock layer; only `phy` remains linked in the seam).

---

## SoC Support Matrix (`esp32-cam-ll` & `esp32-cam-hal`)

| SoC | `TargetChip` | Backend Type | Feature Flag | DMA / Align | Clock / Reset | Upstream PR Parity |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **ESP32** | `TargetChip::Esp32` | `Esp32I2sCamera` | `esp32` | `I2S0` 4-byte `Lldesc` (`DmaRing`) | `DPORT` + `LEDC` (`XclkHardware`) | Production Xtensa hardware (`start_streaming_with_ring`) |
| **ESP32-S2** | `TargetChip::Esp32S2` | `Esp32S2I2sCamera` | `esp32s2` | `I2S0` 1-byte item, 64-byte PSRAM align | `SYSTEM` + `LEDC` (`Esp32S2XclkHardware`) | Verified `esp-idf @ 2ef4b3a` `I2S0I_WS_IN_IDX = 28` + live Xtensa MMIO |
| **ESP32-S3** | `TargetChip::Esp32S3` | `Esp32S3LcdCam` | `esp32s3` | `LCD_CAM` + AHB `GDMA` (`peri_sel = 5`) | `SYSTEM` + `LCD_CAM` `CAM_CLK` | PR #868 (`is_psram_frame_complete`), PR #873 (`deinit` XCLK detach low), live Xtensa MMIO |
| **ESP32-S31** | `TargetChip::Esp32S31` | `Esp32S31LcdCam` | `esp32s31` | `LCDCAM` + AXI `GDMA` 8-byte `AxiDmaDesc`, full 32-bit `inlink_addr` | `HP_SYS_CLKRST` + `CAM_CLK_PAD_OUT` | PR #872 (`ESP32-S31`), PR #873 (`deinit` clock gate + XCLK detach), live RISC-V MMIO |

---

## Supported Camera Sensors (18 Drivers in `esp32-cam-sensors`)

| Sensor | Vendor | PID | Max Resolution | Formats | Special Capabilities |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`OV2640`** | OmniVision | `0x26` | `1600 x 1200` (`UXGA`) | JPEG, YUV422, RGB565, Grayscale | Hardware JPEG encoder, 16:9 `1280x720` (`HD`) windowing, DSP/Sensor bank tuning |
| **`OV3660`** | OmniVision | `0x3660` | `2048 x 1536` (`QXGA`) | JPEG, YUV422, RGB565, Raw | 16-bit SCCB addressing, PLL clock divider, PR #871 padded EOI fallback |
| **`OV3640`** | OmniVision | `0x364C` | `2048 x 1536` (`QXGA`) | JPEG, YUV422, RGB565, Raw | Standalone feature (`--features ov3640`), PR #870 native window/PLL/JPEG/format control |
| **`OV5640`** | OmniVision | `0x5640` | `2592 x 1944` (`QSXGA`) | JPEG, YUV422, RGB565, Raw | 16-bit SCCB addressing, embedded MCU autofocus (`CameraSensor::af_*` + `CameraDriver::af_*`) |
| **`OV7670`** | OmniVision | `0x76` | `640 x 480` (`VGA`) | YUV422, RGB565, Raw Bayer | Classic VGA DVP timing & color matrix control |
| **`OV7725`** | OmniVision | `0x77` | `640 x 480` (`VGA`) | YUV422, RGB565, Raw RGB | High-sensitivity low-light VGA sensor |
| **`NT99141`** | Novatek | `0x1410` | `1280 x 720` (`HD`) | JPEG, YUV422, RGB565 | Native 720p HD JPEG output |
| **`GC2145`** | GalaxyCore | `0x2145` | `1600 x 1200` (`UXGA`) | YUV422, RGB565, Raw Bayer | Page-banked registers, runtime `GcWindowMode` & `gc-windowing-default` feature |
| **`GC0308`** | GalaxyCore | `0x9B` | `640 x 480` (`VGA`) | YUV422, RGB565, Grayscale | Low-power VGA sensor, runtime `GcWindowMode` & `gc-windowing-default` feature |
| **`GC032A`** | GalaxyCore | `0x232A` | `640 x 480` (`VGA`) | YUV422, RGB565, Raw Bayer | Sub-miniature 1/10" VGA sensor |
| **`BF3005`** | BYD | `0x30` | `640 x 480` (`VGA`) | YUV422, RGB565, Raw Bayer | Integrated auto-exposure / white-balance |
| **`BF20A6`** | BYD | `0x20A6` | `640 x 480` (`VGA`) | YUV422, Grayscale | Ultra-compact VGA sensor |
| **`SC101IOT`** | SmartSens | `0xDA4A` | `1280 x 720` (`HD`) | YUV422, Raw RGB | 720p IoT CMOS image sensor |
| **`SC030IOT`** | SmartSens | `0x9A46` | `640 x 480` (`VGA`) | YUV422, Raw Bayer | Page-switched VGA IoT sensor |
| **`SC031GS`** | SmartSens | `0x0031` | `640 x 480` (`VGA`) | Grayscale (`RAW MONO`) | Global-shutter monochrome sensor |
| **`MEGA_CCM`** | Arducam | `0x039E` | `2592 x 1944` (`5MP`) | JPEG, YUV422, RGB565 | 16-bit SCCB bridge camera module |
| **`HM1055`** | Himax | `0x1055` | `1280 x 720` (`HD`) | YUV422, RGB565, Raw | 720p color CMOS sensor |
| **`HM0360`** | Himax | `0x0360` | `640 x 480` (`VGA`) | Grayscale (`RAW MONO`) | Ultra-low-power wake-on-motion monochrome sensor |

---

## Hardware Architecture (`ESP32-WROVER-DEV` + `OV2640`)

### Pin Mapping (`WroverKitPins`)

| Signal | ESP32 GPIO | Direction | Notes |
| :--- | :--- | :--- | :--- |
| **`XCLK`** | `GPIO 21` | Output (`LEDC_CH0`) | `24 MHz` master clock (keeps harmonics out of Wi-Fi channels 1, 6 and 11) |
| **`SIOD` (`SDA`)** | `GPIO 26` | Bi-directional (`I2C0`) | `200 kHz` SCCB data (`crates/klipper-cam-fw/src/main.rs:7884`) |
| **`SIOC` (`SCL`)** | `GPIO 27` | Output (`I2C0`) | `200 kHz` SCCB clock (`crates/klipper-cam-fw/src/main.rs:7884`) |
| **`VSYNC`** | `GPIO 25` | Input (`I2S0I_V_SYNC`) | Frame vertical sync (`inverted` in `GPIO_FUNC_IN_SEL_CFG`) |
| **`HREF`** | `GPIO 23` | Input (`I2S0I_H_ENABLE`) | Line horizontal reference |
| **`PCLK`** | `GPIO 22` | Input (`I2S0I_WS_IN`) | Pixel clock (`signal index 28`) |
| **`D7` .. `D4`** | `GPIO 35, 34, 39, 36` | Input (`I2S0I_DATA_IN7..4`) | Input-only pads (`RTC_IO_SENSOR_PADS_REG` digital mux enabled) |
| **`D3` .. `D0`** | `GPIO 19, 18, 5, 4` | Input (`I2S0I_DATA_IN3..0`) | `GPIO 4` is strictly `D0` on `WROVER-KIT` (never driven as Flash LED; Invariant 71) |
| **`PSRAM CS# / CLK`** | `GPIO 16, 17` | Internal (`40 MHz` QSPI) | `4 MB` external PSRAM (`PsramCacheF40mS40m`, `GPIO 16` pull-up in bootloader) |

---

## HTTP API Reference (`klipper-cam-fw`)

### Port 80 — Control, Telemetry, Snapshot, Stream Redirect, & Wireless OTA

| Method & Path | Content-Type | Description |
| :--- | :--- | :--- |
| **`GET /`** | `text/html` | Landing page linking to `/status`, `/snapshot`, `:81/stream`, `/panel`, and `/update`. |
| **`GET /status`** | `application/json` | JSON health, memory, and pipeline diagnostics (`uptime_ms`, `free_heap`, `free_psram`, `wifi_rssi`, `active_partition`, `framesize`, `camera_enabled`, `stream_active`, `reset_reason`, `app_sha256`, `core1_stack_hwm`, and cycle/drop counters). In `--features ota-only` mode, reports `"camera_enabled":false` and `"stream_active":false`. |
| **`GET /snapshot`** | `image/jpeg` | Latest validated JFIF frame from the `TripleFrameBuffer` (`Cache-Control: no-store`). |
| **`GET /stream`** / **`GET /?action=stream`** | `text/plain` | Legacy C URL compatibility: returns `307 Temporary Redirect` with sanitized `Location: http://<host>:81/stream` (`400 Bad Request` on invalid `Host` header). |
| **`GET /control`** | `application/json` | Read-only current `OV2640` parameters (`framesize`, `quality`, `brightness`, `contrast`, `saturation`, `special_effect`, `hmirror`, `vflip`, `awb`, `agc`, `aec`, `ae_level`). |
| **`POST /control?var=<k>&val=<v>[&save=1]`** | `application/json` | Live `OV2640` SCCB register update; when `save=1` is set, persists the 32-byte CRC32 `SavedCameraSettings` block inside `KCFG` flash (`OFF_CAMERA_SETTINGS = 187..219`, `FLAG_CAMERA_SETTINGS_VALID = 0x04`) and restores it on boot after Wi-Fi bring-up (Invariant 70 compliant). |
| **`POST /control/reset`** | `application/json` | Clears `FLAG_CAMERA_SETTINGS_VALID` in `KCFG` and restores default camera settings. |
| **`GET /panel`** | `text/html` | Self-contained dark-mode interactive Camera Control & Live Preview dashboard. |
| **`GET /update`** / **`POST /update`** | `text/html` / `text/plain` | Authenticated wireless OTA firmware upload (`X-OTA-Token` required) writing the passive `ota_0`/`ota_1` slot, verifying SHA-256 read-back, updating `otadata`, and triggering `software_reset()`. Remains active in `--features ota-only` recovery builds. |

### Port 81 — Dedicated MJPEG Stream

| Method & Path | Content-Type | Description |
| :--- | :--- | :--- |
| **`GET :81/stream`** | `multipart/x-mixed-replace;boundary=123456789000000000000987654321` | Continuous MJPEG video stream for Klipper / Crowsnest / Moonraker / Mainsail / Fluidd (`Cache-Control: no-store`). |

---

## Building, Testing, & Verification

### 1. Host Verification Gates & Standalone Example

All crates compile and run unit/integration tests on the host (`x86_64-unknown-linux-gnu`) without hardware attached:

```bash
# Formatting, Clippy, workspace tests, and license/advisory audit
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check

# Feature matrix, 10-case C parity suite, and standalone take_picture example
cargo test -p esp32-cam-sensors --features gc-windowing-default --locked
cargo test -p esp32-cam-ll --all-features --locked
cargo test -p esp32-cam-hal --all-features --locked
cargo test -p esp32-cam-hal --all-features --test c_parity_suite --locked
cargo run -p esp32-cam-hal --features sensors --example take_picture --locked
cargo test -p klipper-cam-fw --features ota-only --locked

# Cold-boot / MMIO / Pure-Rust workspace invariants
cargo xtask verify-invariants --allow-missing-bootloader
cargo xtask verify-pure-rust --allow-phase1

# Miri undefined-behavior checks on pure-Rust & low-level crates
cargo +nightly-2026-11-10 miri test --locked -p esp32-cam-ll -p esp32-cam-conversions -p esp32-cam-types
```

### 2. Configuring Local Wi-Fi Credentials (`.env.local`)

Secrets are never hardcoded or tracked in Git. Store compile-time `WIFI_PASS` and `WIFI_OTA_TOKEN` (and optional `WIFI_SSID`) in an untracked `.env.local` file with `0600` permissions:

```bash
install -m 600 /dev/null .env.local
# Add WIFI_SSID=..., WIFI_PASS=..., WIFI_OTA_TOKEN=...
```

An Xtensa release build fails when `WIFI_PASS` or `WIFI_OTA_TOKEN` is unset, empty, or the public default. An Open Wi-Fi network requires `--features allow-open-wifi`.

### 3. Bare-Metal Xtensa Build, Minimal Recovery Mode, & Size Gate (`+esp`)

```bash
set -a && source .env.local && set +a

# Lint full firmware and minimal ota-only recovery mode
cargo +esp clippy --target xtensa-esp32-none-elf -Zbuild-std=core,alloc --workspace --release -- -D warnings
cargo +esp clippy --target xtensa-esp32-none-elf -Zbuild-std=core,alloc -p klipper-cam-fw --features ota-only --release -- -D warnings

# Build release ELF and verify image size <= 0x1B0000 (1,769,472 B)
cargo +esp build --target xtensa-esp32-none-elf -Zbuild-std=core,alloc -p klipper-cam-fw --release
espflash save-image --chip esp32 target/xtensa-esp32-none-elf/release/klipper-cam-fw fw.bin

# Build minimal camera-off OTA recovery firmware
cargo +esp build --target xtensa-esp32-none-elf -Zbuild-std=core,alloc -p klipper-cam-fw --features ota-only --release
```

### 4. Dual-Slot OTA Deployment (`cargo xtask ota-deploy`)

Use the pure-Rust `xtask` CLI for staging, header/SHA-256 verification, and wireless OTA deployment:

```bash
# Stage and validate the firmware image without touching the network
cargo xtask ota-deploy --stage-only

# Deploy over HTTP POST /update to a target host (only with explicit operator confirmation)
cargo xtask ota-deploy --host <camera-ip>
```

---

## Klipper / Moonraker / Mainsail / Fluidd Configuration

```ini
[webcam klipper_esp32_cam]
location: printer
service: mjpegstreamer-adaptive
target_fps: 5
stream_url: http://<camera-ip>:81/stream
snapshot_url: http://<camera-ip>/snapshot
flip_horizontal: False
flip_vertical: False
```

Legacy clients configured with `http://<camera-ip>/stream` or `http://<camera-ip>/?action=stream` receive a `307 Temporary Redirect` to `http://<camera-ip>:81/stream`.

---

## License

Dual-licensed under `Apache-2.0 OR MIT`.
