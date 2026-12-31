# CLAUDE.md — esp32-camera

Pure bare-metal `#![no_std]` Rust workspace for an ESP32-WROVER OV2640 camera and Klipper HD MJPEG streaming firmware: the application firmware, a pure-Rust second-stage bootloader, and clean-room RF/clock, WPA2 and Wi-Fi MAC crates that replace the Espressif C archives. Full architecture and hardware notes are in `README.md`; bootloader provenance is in `firmware/README.md`.

## Where work stands (read first)

- **LOCKED IMMUTABLE PERFORMANCE FLOOR (`2026-12-27`, User Mandate, Project Invariant `P-2`)**: `docs/superpowers/plans/2026-12-25-wifi-stack-throughput-stability-baseline.md` + machine-readable floors `docs/benchmarks/wifi_performance_floor_silicon.json` & `docs/benchmarks/wifi_performance_floor_host_glb046.json` (**Wave 11 `811220d` on `master`**, live on `172.22.1.55` `ota_0`, `fw_wave11_v81_fullstack_zero.bin`, `app_sha256` `dbaf5ef08f77`, full `.bin` SHA-256 `206d84a9b48f`, superseding Wave 10 `33c5292` / `9b1f6ae`; sibling `esp32-wifi-mac-rs` `7a4739e` on `main`): 4-byte word-wide `StackHwmCache`, 2-digit `SliceWriter` decimal fast path, cold-section boot/fallback helpers, single-shot Port 80 TCP `FIN` piggyback + RFC 9293 active `FinWait1/Closing/LastAck` drain, and unconditional GNU `ld` `EXCLUDE_FILE` + SPI0 cache-line `ASSERT` guards (`bb_init`, `register_chipv7_phy`, `ram_rfcal_pwrctrl`, `esp_hal_start_app_core`); `1,178,032 B` flash (`-8,608 B` vs. Wave 10), `262,136 B` static DRAM (`0 B`), `50,856 B` IRAM (`-200 B`), `81,920 B` free DRAM, `1,283,272 B` free PSRAM, `0 B` drift across all `10` upstream symbols `0x400e1d90..0x401a33f4` (`StaMacCore` `0x40155930` / `0x4015da28`, `Aes128Key2x::encrypt_rounds` `0x4019a0e8`, `esp_hal_start_app_core` `0x401a33f4`); certified **`PARETO_BETTER_VERIFIED` (`exit 0`)** via 7-pair (`14`-leg) interleaved live silicon test on Ch 6 `02:ec:da:b7:c8:b4` (`-61 dBm`, `27.8 KB` JPEGs: `20` improved, `41` parity, `0` regressed, `0` confounds — `3.351 Mbps` solo [`14.98 FPS`, `98.3 ms` max gap], `3.361 Mbps` loaded [`57.07 ms` ping max, `0` rescues], `3.041 Mbps` sat [`165` HTTP OK, `170.4 ms` max gap, `0` `ring_full`], `34.97 ms` p50 / `45.55 ms` p95 `/status`, `85.03 ms` max loop, `8.05%` `partial_ba`, `0` reboots, `0 B` heap drift, `0` HW errors) plus a `3.6`-hour live soak (`3.45 Mbps` solo / `15.0 FPS`, `3.104 Mbps` sat, `35.29 ms` `/status`, `0` errors). Both floor JSONs use a strict monotone ratchet (`28` silicon thresholds tightened, `0` lowered, `0` tolerances widened). No future work may degrade below this locked floor on any Pareto dimension, and neither floor JSON may be relaxed or overwritten without explicit user approval and a `PARETO_BETTER_VERIFIED` paired `A -> B -> A` run.
- Current handoff: `docs/superpowers/plans/2026-12-29-helium-swarm-master-completion-plan.md` (Wave 13 Stages `S1`/`S2`/`S4` and `S3` Attempt 9 merged uncommitted on `master` @ `01bec7d` for external review; `AMPDU_TX_HW_CERTIFIED = false` until `01bec7d -> Wave 13` STA `partial_ba` bisection finishes; live `172.22.1.55` remains on locked Wave 11 `811220d`). Prior handoff: `docs/superpowers/plans/2026-11-25-code-review-repair-handoff-plan.md` (Tasks 2–5 landed in `d5ace99`..`832bbaa`). Silicon status and register contracts: `docs/superpowers/plans/2026-11-20-wifi-sta-wpa2-data-plane-handoff-plan.md` (prior Phase 3C handoff: `docs/superpowers/plans/2026-11-16-rea-pure-rust-handoff-plan.md`; base plan: `docs/superpowers/plans/2026-11-14-rea-full-rust-firmware-plan.md`). Phases 0–3B are executed and verified; C-predecessor parity (`671c83f`), pure-Rust `EspAppDesc` (`c930450`), sibling audit fixes (`c00d01a`, `ee1cc4a`, `5b02db9`), and configurable camera roles (`525512c`) are on `master`. Phase 3C (`esp32-cam-wifi-mac`) silicon status: SoftAP `KlipperCam-Setup-E73C` and STA scan + Open Auth + Assoc + WPA2 4-way handshake `Connected` (`~1.23s`) are verified; post-`Connected` WPA2-CCMP DHCP data plane certification on the latest `master` build is next. Phase 3D (PHY crate) and the remainder of Phase 3E (drop `--allow-phase1`) are queued; do not start 3D before 3C is certified on silicon.
- The handoff was written on a Linux host (`/home/console-admin/...`, `/dev/serial/by-id/...`, `eno1`). The repo is also worked on from Windows; see the host notes under "Build and verify".
- Older workorder findings live in `docs/workorders/`; superseded designs in `docs/archive/`.

## Branch policy

- Work directly on `master` (the default branch). Do not create feature branches unless the user asks.
- Push only to `master` unless told otherwise. Never force-push.
- Commit and push only when the user asks.
- The Claude desktop app may run a session in a worktree under `.claude/worktrees/` (gitignored). Run every command from that worktree root; never `cd` into the main checkout from it.

## Build and verify (run before claiming work is done)

Toolchain is pinned in `rust-toolchain.toml` (Rust 1.99.1, with rustfmt and clippy). Host-side tooling is pure Rust (`crates/xtask`): there are no Python or shell scripts in this repo any more, and `cargo xtask verify-pure-rust` fails if a `.py`, `.sh`, `.c`, `.cpp`, `.h` or `.S` file is added anywhere outside `.git/`, `target/` and `.agents/`.

Host gates (match the `host` and `invariants` jobs in `.github/workflows/rust.yml`):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check
cargo xtask verify-invariants --allow-missing-bootloader
cargo xtask verify-pure-rust --allow-phase1
```

Miri (nightly; CI `miri` job):

```bash
cargo +nightly miri test -p esp32-cam-ll -p esp32-cam-conversions -p esp32-cam-types -p esp32-cam-bootloader -p esp32-cam-rf-clock -p esp32-cam-wpa2 -p esp32-cam-wifi-mac
```

Firmware (Xtensa, needs the `esp` toolchain from `espup` and `-Zbuild-std`; no hardware needed to build):

```bash
cargo +esp clippy --target xtensa-esp32-none-elf -Zbuild-std=core,alloc --workspace --release -- -D warnings
cargo +esp build --target xtensa-esp32-none-elf -Zbuild-std=core,alloc -p klipper-cam-fw --release
cargo xtask build-bootloader
cargo xtask verify-invariants
```

`cargo +esp fw` and `cargo +esp fw-check` are aliases for the first two (see `.cargo/config.toml`). CI additionally runs `espflash save-image` and enforces a firmware size gate of at most `0x1B0000` bytes (1,769,472 B). The CI `host` and `xtensa` jobs stage the upstream `esp-wifi-sys-esp32` 0.4.0 crate for `crates/esp-wifi-sys-esp32-seam`; locally the seam `build.rs` finds it in the cargo registry after `cargo fetch`, or via `ESP_WIFI_SYS_ESP32_UPSTREAM_DIR`.

- Use `--locked`. Do not change `Cargo.lock` unless a dependency change requires it.
- The second-stage bootloader is built from `crates/esp32-cam-bootloader` by `cargo xtask build-bootloader` into `target/xtensa-esp32-none-elf/release/esp32-cam-bootloader.bin`. No bootloader binary is committed (the legacy `firmware/bootloader_v554_gpio16.bin` was deleted in the pure-Rust migration), and `verify-pure-rust` without `--allow-phase1` rejects one.
- Hardware and LAN subcommands touch a real device: `cargo xtask ota-deploy`, `cargo xtask ensure-serial-passive`, `espflash flash`, and `cargo run --target xtensa-esp32-none-elf` (its runner flashes). Never run them without explicit user confirmation.
- Windows host notes: `cargo xtask` builds the tooling for the current host (the alias deliberately pins no `--target`). `verify-invariants` skips the udev and `/dev/serial` checks when they do not exist. `ensure-serial-passive` is Linux-only.
- Nested worktree note: a worktree under `.claude/worktrees/` sits inside the main checkout, so cargo merges both `.cargo/config.toml` files and doubles the Xtensa linker flags. The firmware link then fails with `linker script file 'linkall.x' appears multiple times`. For Xtensa builds from such a worktree, set `RUSTFLAGS="-C link-arg=-nostartfiles -C link-arg=-Tlinkall.x"`, which replaces the merged value. Host gates and CI are unaffected.
- Dependency audit: `cargo deny check` is the CI gate; `cargo audit` is also available locally. The two unmaintained-crate notices (`paste`, `unsafe-libyaml`) are upstream esp-rs build-time transitive deps and are allow-listed in `deny.toml`.
- Multi-facet performance & silicon certification (Project Invariants `P-1` & `P-2`): host `GLB-046` microbenchmarks and static flash/DRAM size checks prove host-side behavior only (`HOST_PROXY_CANDIDATE_ONLY`) and never justify end-to-end `"zero regressions/degradations"` claims. Before certifying any optimization wave on silicon, run all 8 facets in `docs/superpowers/plans/2026-12-25-wifi-stack-throughput-stability-baseline.md` Section 8.5 against the locked Wave 11 (`811220d`) immutable floor — including `readelf` hot-symbol drift checks (`StaMacCore::handle_tx_done_action` `0x40155930` / `poll_tick` `0x4015da28`, `esp_hal_start_app_core` `0x401a33f4`, `libphy` SPI0 cache phase), back-to-back paired `A -> B -> A` six-phase silicon benchmarks on matched BSSID/channel (`<= 2 dB` RSSI, `<= 15%` mean JPEG bytes), and `~/.gemini/config/scripts/verify_pareto_claim.py --baseline docs/benchmarks/wifi_performance_floor_silicon.json --candidate <cand_hw.json> --require-paired-aba --assert-no-degradation`.

## Workspace layout (16 crates)

- `crates/esp32-cam-types` — shared types, errors, frame sizes, pixel formats
- `crates/esp32-cam-sccb` — SCCB (I2C-like) bus and mock
- `crates/esp32-cam-sensors` — 18 sensor drivers plus golden tests
- `crates/esp32-cam-conversions` — JPEG/YUV/BMP conversion, fixtures and proptests
- `crates/esp32-cam-ll` — low-level I2S/LCD_CAM DMA ring, drain, compile-fail UI tests
- `crates/esp32-cam-hal` — driver layer, dynamic frame pool, and C-parity test suite
- `crates/klipper-cam-fw` — firmware binary (HTTP ports 80/81, OTA, Wi-Fi, SoftAP provisioning, telemetry)
- `crates/esp32-cam-bootloader` — pure-Rust multi-SoC second-stage bootloader at `0x1000` (GPIO16 PSRAM pull-up, OTADATA rollback, Secure Boot, flash encryption, MMU jump)
- `crates/esp32-cam-rf-clock` — RTC/RF clock, regulatory and printf-compat code replacing Espressif `librtc`/`libregulatory`/`libprintf`
- `crates/esp32-cam-wpa2` — WPA2/WPA3 supplicant and authenticator (AES, CCM, GCMP, SAE, OWE, PMF, FT, EAPOL) replacing `libwpa_supplicant.a`
- `crates/esp32-cam-eap` — WPA2/WPA3-Enterprise EAP-TLS/TTLS/PEAP/MSCHAPv2 and minimal X.509/TLS engine
- `crates/esp32-cam-wifi-mac` — 802.11 STA/SoftAP MAC/LMAC MMIO, DMA ring (`DynamicWifiDma`/`InlineWifiDma`/`ExternalWifiDma`), rate control, smoltcp/embassy driver replacing `libnet80211.a`/`libpp.a`
- `crates/esp32-cam-wifi-mesh` — pure-Rust 802.11 tree-mesh topology, IE encoding, and routing layer
- `crates/esp-wifi-sys-esp32-seam` — temporary ESP32 seam over upstream `esp-wifi-sys-esp32` that retains only the PHY (and optional `coexist`/`btdm`) archives (retired in Phase 3D)
- `crates/esp-wifi-sys-esp32s3-seam` — temporary ESP32-S3 seam over upstream `esp-wifi-sys-esp32s3` that retains only the PHY (and optional `coexist`/`btdm`) archives
- `crates/xtask` — host tooling: `verify-invariants`, `verify-pure-rust`, `build-bootloader` (nine-SoC packer), `wrap-esp-image-elf`, `ota-deploy`, `ensure-serial-passive`, `bootstrap-env`, `certify-silicon`, `elf-audit`, `pareto-check`
- `fuzz/` — cargo-fuzz targets (standalone workspace, not part of the default build)
- Connected standalone sibling repositories kept in source parity: `esp32-camera-rs` (6 camera crates + `fuzz/`), `esp32-wifi-mac-rs` (7 Wi-Fi/RF/seam crates), and `esp32-rust-bootloader` (`esp32-rust-bootloader` + `xtask`)

## Safety rules for this codebase

- Hardware-unsafe code (`unsafe`, DMA, MMIO, PSRAM, static state) must keep `// SAFETY:` comments (`clippy::undocumented_unsafe_blocks` is warn).
- No `unwrap()` in non-test code (`clippy::unwrap_used` is warn). Prefer typed errors.
- Preserve the GPIO16 PSRAM chip-select cold-boot behaviour and the Core 1 / APP_CPU producer invariants documented in `README.md` and `firmware/README.md`. `cargo xtask verify-invariants` checks the static side; changing them needs a hardware A/B, not just tests.
- Do not commit secrets. `.env.local` and `WIFI_*` / `WIFI_OTA_TOKEN` values stay local.

## Working with Claude (Superpowers and token economy)

- Plugins: Superpowers (`Mr-Molina/superpowers`, marketplace name `superpowers-dev`) and Microsoft TokenEconomizer (`microsoft/TokenEconomizer`). Local sessions load them from `.claude/settings.json` (`extraKnownMarketplaces` + `enabledPlugins`). Cloud sessions ignore those keys, so point the cloud environment's setup command at `cargo xtask bootstrap-env`, which installs both with the `claude plugin` CLI.
- Use the Superpowers workflow: brainstorm before building features, write a plan for multi-step changes, use test-driven development for bug fixes and new behaviour, debug with systematic root-cause analysis, and check verification output before claiming success.
- For broad searches across crates, delegate to an Explore subagent and ask for the conclusion, not file dumps.
- Read large files in ranges (`offset`/`limit`) and search before reading. The biggest sources are `klipper-cam-fw/src/main.rs`, `http.rs`, `jpeg_codec.rs`, `esp32_i2s.rs`, and in `esp32-cam-wifi-mac` `sta_fsm.rs` and `lmac_mmio.rs`.
- Do not read `target/`, `Cargo.lock` (unless a dependency question needs it), `.git/`, or `.agents/`.
- Prefer `Grep` with `head_limit` over `cat`-ing files.
- `.agents/` is a gitignored, per-machine governance ledger seeded by the user's wakeup tooling. Do not commit it or depend on it from code. Root `AGENTS.md` is a pointer to this file for non-Claude agents.
