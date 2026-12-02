# Project Dependency Context

This document provides a plain-language overview of every external and internal dependency in `esp32-camera`, along with the programming language each component is written in.

Almost everything in this repository is written in bare-metal (`no_std`) **Rust**—the **only** non-Rust code linked into the ESP32 firmware is Espressif's single precompiled **C** radio calibration archive (`libphy.a`), linked through the local `esp-wifi-sys-esp32-seam` patch crate.

---

## 1. External Crates (Third-Party Dependencies)

### ESP32 Hardware & Runtime (`klipper-cam-fw`, Xtensa target only)
- **`esp-hal` (`1.2.2`)** — **Rust (+ inline Xtensa assembly)** — Talks directly to the ESP32's hardware peripherals (GPIO, I2C, I2S, timers, clocks, dual-core CPU startup).
- **`esp-alloc` (`0.11.0`)** — **Rust** — Provides a heap memory allocator for dynamic buffers on the microcontroller.
- **`esp-storage` (`0.10.0`)** — **Rust** — Reads and writes the ESP32's internal SPI flash chip (Wi-Fi settings and OTA updates) via ROM flash calls.
- **`esp-bootloader-esp-idf` (`0.6.0`)** — **Rust** — Supplies the ESP-IDF application header/descriptor layout so the ESP32 ROM and partition table recognize the firmware image.
- **`esp-println` (`0.18.0`)** — **Rust** — Prints diagnostic log lines over the USB serial port (`UART0`).
- **`esp-backtrace` (`0.20.0`)** — **Rust (+ inline Xtensa assembly)** — Catches panics/crashes and prints a stack trace over serial before halting/resetting.
- **`static_cell` (`2.1.1`)** — **Rust** — Safely initializes `'static` global buffers and drivers once at boot without heap allocation.

### Networking & Radio
- **`smoltcp` (`0.12.0`)** — **Rust** — Lightweight TCP/IP network stack (IPv4, DHCP, TCP sockets for the web UI and MJPEG stream).
- **`esp-phy` (`0.3.0`)** — **Rust (FFI wrapper)** — High-level Rust wrapper that initializes and calibrates the ESP32's 2.4 GHz radio hardware by calling into `esp-wifi-sys-esp32`.
- **`esp-wifi-sys-esp32` (`0.3.0`, patched via `[patch.crates-io]` to `crates/esp-wifi-sys-esp32-seam`)** — **Rust + precompiled C (`libphy.a`)** — The Rust seam crate replaces Espressif's C Wi-Fi/RTOS/clock blobs with pure Rust and links only the single precompiled C static archive `libphy.a` for RF radio calibration.

### Shared Embedded & Host/Test-Only Crates
- **`embedded-hal` (`1.0.0`)** — **Rust** — Standard hardware bus traits (used by the camera's SCCB/I2C driver).
- **`proptest` (`1`)** *(dev/test only)* — **Rust** — Property-based randomized testing for image/pixel conversions (`esp32-cam-conversions`).
- **`trybuild` (`1.0.122`)** *(dev/test only)* — **Rust** — Compile-fail testing for low-level DMA safety invariants (`esp32-cam-ll`).
- **`libc` (`0.2`)** *(Linux host `xtask` only)* — **Rust (FFI bindings to the OS C library)** — Exposes Linux system calls to the host-side `xtask` tool.

---

## 2. Internal Crates (Written in This Repository)

### Camera Pipeline
- **`esp32-cam-types`** — **Rust** — Shared camera types, resolutions, pixel formats, and error enums. Zero external dependencies.
- **`esp32-cam-sccb`** — **Rust** — SCCB/I2C register protocol for configuring camera sensors.
- **`esp32-cam-sensors`** — **Rust** — Camera sensor drivers (compiled with only the `ov2640` feature enabled).
- **`esp32-cam-conversions`** — **Rust** — Software image and pixel format conversions.
- **`esp32-cam-ll`** — **Rust** — Low-level ESP32 I2S camera peripheral and DMA ring buffer driver.
- **`esp32-cam-hal`** — **Rust** — High-level camera abstraction combining the crates above.

### Custom Wi-Fi, Radio & Security Stack
- **`esp32-cam-wpa2`** — **Rust** — WPA2-PSK 4-way handshake, PBKDF2/PMK key derivation, and AES-CCMP encryption/decryption. Zero external dependencies.
- **`esp32-cam-rf-clock`** — **Rust** — ESP32 RF clock and radio coexistence register control. Zero external dependencies.
- **`esp-wifi-sys-esp32-seam`** — **Rust + precompiled C (`libphy.a`)** — Local patch crate for `esp-wifi-sys-esp32` wiring pure-Rust shims + `libphy.a` into `esp-phy`.
- **`esp32-cam-wifi-mac`** — **Rust** — 802.11 Wi-Fi STA/SoftAP state machines, LMAC hardware DMA rings, CCMP framing, and `smoltcp` network adapter.

### Application, Bootloader & Dev Tooling
- **`klipper-cam-fw`** — **Rust (+ inline Xtensa assembly, plus embedded HTML/CSS/JS strings for the web UI)** — Main firmware binary (camera producer/consumer pipeline, Wi-Fi, HTTP/MJPEG servers on Ports 80 & 81, SoftAP setup portal, and OTA updater).
- **`esp32-cam-bootloader`** — **Rust (+ inline Xtensa assembly)** — Custom second-stage bootloader (flash/PSRAM/clock init, SHA-256 image verification, OTA slot switching and rollback). Zero external dependencies.
- **`xtask`** — **Rust** — Host-side CLI (`cargo xtask ...`) for invariant verification, pure-Rust audits, and deployment helpers.
