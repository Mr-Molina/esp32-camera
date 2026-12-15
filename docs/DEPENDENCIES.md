# Project Dependency Context

This document provides a plain-language overview of every external and internal dependency in `esp32-camera`, along with the programming language each component is written in.

Almost everything in this repository is written in bare-metal (`no_std`) **Rust**—the **only** non-Rust code linked into the firmware by default is Espressif's single precompiled **C** radio calibration archive (`libphy.a`), linked through the local `esp-wifi-sys-esp32-seam` (or `esp-wifi-sys-esp32s3-seam`) patch crate.

---

## 1. External Crates (Third-Party Dependencies)

### ESP32 Hardware & Runtime (`klipper-cam-fw`, Xtensa target only)
- **`esp-hal` (`1.3.0`)** — **Rust (+ inline Xtensa assembly)** — Talks directly to the ESP32's hardware peripherals (GPIO, I2C, I2S, timers, clocks, dual-core CPU startup).
- **`esp-alloc` (`0.12.0`)** — **Rust** — Provides a heap memory allocator for dynamic buffers on the microcontroller.
- **`esp-storage` (`0.11.0`)** — **Rust** — Reads and writes the ESP32's internal SPI flash chip (Wi-Fi settings and OTA updates) via ROM flash calls.
- **`esp-println` (`0.19.0`)** — **Rust** — Prints diagnostic log lines over the USB serial port (`UART0`).
- **`esp-backtrace` (`0.21.0`)** — **Rust (+ inline Xtensa assembly)** — Catches panics/crashes and prints a stack trace over serial before halting/resetting.
- **`static_cell` (`2.1.1`)** — **Rust** — Safely initializes `'static` global buffers and drivers once at boot without heap allocation.
- *(Note: `esp-bootloader-esp-idf` was replaced by an in-tree pure-Rust `EspAppDesc` header in `klipper-cam-fw`.)*

### Networking & Radio
- **`smoltcp` (`0.13`)** — **Rust** — Lightweight TCP/IP network stack (IPv4, DHCP, raw/TCP sockets for the web UI and MJPEG stream).
- **`embassy-net-driver` (`0.2`, optional)** — **Rust** — Optional async `embassy-net` driver trait integration for `esp32-cam-wifi-mac`.
- **`esp-phy` (`0.4.0`)** — **Rust (FFI wrapper)** — High-level Rust wrapper that initializes and calibrates the 2.4 GHz radio hardware by calling into `esp-wifi-sys-esp32` / `esp-wifi-sys-esp32s3`.
- **`esp-wifi-sys-esp32` & `esp-wifi-sys-esp32s3` (`0.4.0`, patched via `[patch.crates-io]` to `crates/esp-wifi-sys-esp32-seam` and `crates/esp-wifi-sys-esp32s3-seam`)** — **Rust + precompiled C (`libphy.a`, plus optional `libcoexist.a` / `libbtdm_app.a`)** — The Rust seam crates replace Espressif's C Wi-Fi/RTOS/clock blobs with pure Rust and link only `libphy.a` by default for RF radio calibration.

### Shared Embedded & Host/Test-Only Crates
- **`embedded-hal` (`1.0.0`)** — **Rust** — Standard hardware bus traits (used by the camera's SCCB/I2C driver).
- **`portable-atomic` (`1.15`, targets without 32-bit atomics only)** — **Rust** — Portable atomic fallback for single-core RISC-V targets such as `esp32c2`.
- **`proptest` (`1`)** *(dev/test only)* — **Rust** — Property-based randomized testing for image/pixel conversions (`esp32-cam-conversions`).
- **`trybuild` (`1.0.122`)** *(dev/test only)* — **Rust** — Compile-fail testing for low-level DMA safety invariants (`esp32-cam-ll`).
- **`libc` (`0.2`)** *(Linux host `xtask` only)* — **Rust (FFI bindings to the OS C library)** — Exposes Linux system calls to the host-side `xtask` tool.

---

## 2. Internal Crates (16 Workspace Members + Synchronized Sibling Repositories)

### Camera Pipeline (synchronized with `Mr-Molina/esp32-camera-rs`)
- **`esp32-cam-types`** — **Rust** — Shared camera types, controls, resolutions, pixel formats, and error enums. Zero external dependencies.
- **`esp32-cam-sccb`** — **Rust** — SCCB/I2C register protocol for configuring camera sensors.
- **`esp32-cam-sensors`** — **Rust** — 18 camera sensor drivers (compiled in `klipper-cam-fw` with only the `ov2640` feature enabled).
- **`esp32-cam-conversions`** — **Rust** — Software JPEG, YUV, and BMP codec and pixel format conversions.
- **`esp32-cam-ll`** — **Rust** — Low-level ESP32/ESP32-S2 I2S and ESP32-S3/ESP32-S31 LCD_CAM peripheral, cache, and DMA ring buffer drivers.
- **`esp32-cam-hal`** — **Rust** — High-level camera driver, static/dynamic frame pools, settings store, and C-parity test suite.

### Custom Wi-Fi, Radio & Security Stack (synchronized with `Mr-Molina/esp32-wifi-mac-rs`)
- **`esp32-cam-wpa2`** — **Rust** — WPA2/WPA3-PSK/SAE/OWE/PMF/FT/GCMP supplicant and authenticator, PBKDF2/HKDF key derivation, and AES-CCMP/GCMP cryptography. Zero external dependencies.
- **`esp32-cam-eap`** — **Rust** — WPA2/WPA3-Enterprise EAP-TLS, EAP-TTLS, PEAP, MSCHAPv2, and minimal X.509/TLS engine.
- **`esp32-cam-rf-clock`** — **Rust** — ESP32 RF clock, RTC, NVS shim, printf-compat, and regulatory domain control. Zero external dependencies.
- **`esp-wifi-sys-esp32-seam`** — **Rust + precompiled C (`libphy.a`)** — Local patch crate for `esp-wifi-sys-esp32` wiring pure-Rust shims + `libphy.a` into `esp-phy`.
- **`esp-wifi-sys-esp32s3-seam`** — **Rust + precompiled C (`libphy.a`)** — Local patch crate for `esp-wifi-sys-esp32s3` wiring pure-Rust shims + `libphy.a` into `esp-phy`.
- **`esp32-cam-wifi-mac`** — **Rust** — 802.11 Wi-Fi STA/SoftAP state machines, multi-SoC LMAC hardware DMA rings (`DynamicWifiDma`, `InlineWifiDma`, `ExternalWifiDma`), CCMP framing, `compact` DRAM profile, and `smoltcp`/`embassy` network adapters.
- **`esp32-cam-wifi-mesh`** — **Rust** — Pure-Rust 802.11 tree-mesh IE, topology, and packet router crate.

### Application, Bootloader & Dev Tooling (`esp32-cam-bootloader` synchronized with `Mr-Molina/esp32-rust-bootloader`)
- **`klipper-cam-fw`** — **Rust (+ inline Xtensa assembly, plus embedded HTML/CSS/JS strings for the web UI)** — Main firmware binary (camera producer/consumer pipeline, Wi-Fi, HTTP/MJPEG servers on Ports 80 & 81, SoftAP setup portal, `ota-only` recovery mode, and OTA updater).
- **`esp32-cam-bootloader`** — **Rust (+ inline Xtensa/RISC-V assembly)** — Custom nine-SoC second-stage bootloader (flash/PSRAM/clock init, Secure Boot v1/v2, flash encryption, SHA-256 image verification, and deferred post-verify OTADATA rollback). Zero external dependencies.
- **`xtask`** — **Rust** — Host-side CLI (`cargo xtask ...`) for invariant verification, pure-Rust audits, nine-SoC bootloader ELF packing, and OTA deployment helpers.
