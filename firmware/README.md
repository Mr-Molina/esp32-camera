# ESP32-WROVER 2nd-Stage Bootloader Provenance

This directory no longer stores a pre-compiled bootloader binary. The repository builds the 2nd-stage bootloader from pure-Rust source in `crates/esp32-cam-bootloader`.

- **Source Crate:** `crates/esp32-cam-bootloader`
- **Build Command:** `cargo xtask build-bootloader`
- **Build Output:** `target/xtensa-esp32-none-elf/release/esp32-cam-bootloader.bin` (flash offset `0x1000`)
- **Size Limit:** `2,048` to `28,672` bytes (`0x7000` bytes maximum, checked by `crates/xtask/src/verify_invariants.rs`)
- **Tracking Policy:** No `.bin` file is committed here. `.gitignore` ignores `*.bin` with no exception, and `cargo xtask verify-pure-rust` rejects committed binary bootloaders without `--allow-phase1`.

---

## 1. GPIO 16 PSRAM-CS Cold-Boot Specification

On `ESP32-WROVER` modules, **GPIO 16** connects directly to the Chip Select (`/CS`) pin of the integrated SPI PSRAM. If GPIO 16 floats or drives low during early boot, PSRAM can contend with the shared SPI flash bus and cause boot loops.

### Register Sequence in `crates/esp32-cam-bootloader/src/gpio16.rs`

`init_gpio16_psram_cs()` first reads `EFUSE_BLK0_RDATA3_REG` (`0x3FF5_A00C`) to decode the 4-bit chip package version (`pkg_ver`). It drives GPIO 16 only on `pkg_ver` `0` (D0WDQ6), `1` (D0WDQ5), or `7` (D0WDR2-V3) so embedded-flash packages remain untouched.

When GPIO 16 is PSRAM CS#, `drive_gpio16_psram_cs()` executes these writes in order to prevent active-low glitches:

1. **`GPIO_OUT_W1TS_REG` (`0x3FF4_4008`)**: writes `GPIO16_BIT` (`1 << 16`) to pre-latch output high.
2. **`GPIO_FUNC16_OUT_SEL_CFG_REG` (`0x3FF4_4570`)**: writes `GPIO16_SIMPLE_OUT_SIG` (`0x0000_0100`) to select simple GPIO output.
3. **`IO_MUX_GPIO16_REG` (`0x3FF4_904C`)**: writes `GPIO16_PULLUP_CFG` (`0x0000_2B00`: `FUN_PU` + `FUN_IE` + `DRV=2` + `MCU_SEL=2`).
4. **`GPIO_ENABLE_W1TS_REG` (`0x3FF4_4024`)**: writes `GPIO16_BIT` (`1 << 16`) to enable the GPIO 16 output driver.
5. **`RTC_IO_DIG_PAD_HOLD_REG` (`0x3FF4_8474`)**: clears only `GPIO16_DIG_PAD_HOLD_BIT` (`1 << 9`) to release any deep-sleep digital pad hold.

> **Note:** GPIO 16 is not an RTC pad, so it has no bit in `RTC_CNTL_HOLD_FORCE_REG` (`0x3FF4_80C8`). `crates/esp32-cam-bootloader/src/gpio16.rs` and `esp32-cam-bootloader.bin` do not reference or write `RTC_CNTL_HOLD_FORCE_REG`.

---

## 2. Build & Verification Commands

### Build the Pure-Rust Bootloader

```bash
cargo xtask build-bootloader
```

### SHA-256 Inspection

```bash
# Linux / macOS
sha256sum target/xtensa-esp32-none-elf/release/esp32-cam-bootloader.bin
```

```powershell
# Windows PowerShell
Get-FileHash -Path target\xtensa-esp32-none-elf\release\esp32-cam-bootloader.bin -Algorithm SHA256
```

### Static Invariant Verification Gate

Run the pure-Rust verifier from the repository root:

```bash
cargo xtask verify-invariants
```

In development environments without a built bootloader binary, pass `--allow-missing-bootloader`.

`verify_bootloader_bin()` in `crates/xtask/src/verify_invariants.rs` checks:

1. Header magic byte `0xE9` at offset `0` and size within `2,048..=28,672` bytes (`0x7000`).
2. Literal `IO_MUX_GPIO16_REG` address `0x3FF4904C` (`\x4c\x90\xf4\x3f`).
3. GPIO 16 pull-up constant `0x2B00` (`\x00\x2b\x00\x00`) or Xtensa opcode equivalents.
4. Literal register addresses for `RTC_IO_DIG_PAD_HOLD_REG` (`0x3FF48474`), `GPIO_OUT_W1TS_REG` (`0x3FF44008`), `GPIO_FUNC16_OUT_SEL_CFG_REG` (`0x3FF44570`), and `GPIO_ENABLE_W1TS_REG` (`0x3FF44024`).

### Live Hardware Status Verification

When hardware is running and the operator authorizes a network check:

```bash
cargo xtask verify-invariants --live-status-url http://<camera-ip>/status
```
