//! Build-time secret gate for `klipper-cam-fw` (`BUILD-07`, `FW-NET-03`,
//! `FW-NET-04`).
//!
//! An Xtensa release build must not ship the public default OTA token or an
//! empty Wi-Fi passphrase, so it fails here when they are missing. Host
//! builds (`cargo test`, clippy) and debug builds are never affected.
//!
//! The policy lives in [`check_release_secrets`] so the host test
//! `tests/wp09_build_policy.rs` can exercise it without a toolchain.

use std::env;
use std::fs;
use std::path::PathBuf;

/// Pure-Rust ESP32 application linker script for `esp-hal 1.3.x`, which moved
/// `linkall.x` out of `esp-hal` while still emitting `hal-defaults.x` and
/// `esp_hal_*.x` fragments into its build `OUT_DIR`.
const ESP32_LINKALL_X: &str = r#"/* Pure-Rust ESP32 linker script for klipper-cam-fw. */

ENTRY(Reset)

RESERVE_DRAM = 0;

MEMORY
{
  reserved_cache_seg     : ORIGIN = 0x40070000, len = 64k
  vectors_seg ( RX )     : ORIGIN = 0x40080000, len =  1k
  iram_seg ( RX )        : ORIGIN = 0x40080400, len = 128k - 0x400
  dram_seg ( RW )        : ORIGIN = 0x3FFAE000 + 8K + RESERVE_DRAM, len = 192K - RESERVE_DRAM
  reserved_rom_data_pro  : ORIGIN = 0x3ffe0000, len = 1088
  reserved_rom_data_app  : ORIGIN = 0x3ffe3f20, len = 1072
  reserved_rom_stack_pro : ORIGIN = 0x3ffe1320, len = 11264
  reserved_rom_stack_app : ORIGIN = 0x3ffe5230, len = 11264
  dram2_seg              : ORIGIN = 0x3ffe7e30, len = 98768
  irom_seg ( RX )        : ORIGIN = 0x400D0020, len = 3M - 0x20
  drom_seg ( R )         : ORIGIN = 0x3F400020, len = 4M - 0x20
  rtc_fast_iram_seg(RWX) : ORIGIN = 0x400C0000, len = 8k
  rtc_fast_dram_seg(RW)  : ORIGIN = 0x3FF80000, len = 8k
  rtc_slow_seg(RW)       : ORIGIN = 0x50000000, len = 8k
}

REGION_ALIAS("ROTEXT", irom_seg);
REGION_ALIAS("RWTEXT", iram_seg);
REGION_ALIAS("RODATA", drom_seg);
REGION_ALIAS("RWDATA", dram_seg);
REGION_ALIAS("RTC_FAST_RWTEXT", rtc_fast_iram_seg);
REGION_ALIAS("RTC_FAST_RWDATA", rtc_fast_dram_seg);

INCLUDE "exception.x"

SECTIONS
{
  INCLUDE "esp_hal_rwtext_sections.x"

  .rwtext : ALIGN(4)
  {
    . = ALIGN(4);
    _rwtext_start = .;
    INCLUDE "esp_hal_rwtext.x"
    *(.rwtext.literal .rwtext .rwtext.literal.* .rwtext.*)
    . = ALIGN(4);
  } > RWTEXT

  .rwtext.wifi :
  {
    . = ALIGN(4);
    INCLUDE "esp_hal_rwtext_radio.x"
    . = ALIGN(4);
    _rwtext_end = .;
    _rwtext_len = . - ORIGIN(RWTEXT);
  } > RWTEXT

  .data : ALIGN(4)
  {
    _data_start = ABSOLUTE(.);
    . = ALIGN(4);
    INCLUDE "esp_hal_rwdata.x"
    . = ALIGN(8);
    *(.sdata .sdata.* .sdata2 .sdata2.*);
    *(.data .data.*);
    *(.data1)
    _data_end = ABSOLUTE(.);
    . = ALIGN(4);
  } > RWDATA

  _sidata = LOADADDR(.data);

  .data.wifi :
  {
    . = ALIGN(4);
    *(.dram1 .dram1.*)
    . = ALIGN(4);
  } > RWDATA

  .bss (NOLOAD) : ALIGN(4)
  {
    _bss_start = ABSOLUTE(.);
    . = ALIGN(4);
    *(.dynsbss)
    *(.sbss)
    *(.sbss.*)
    *(.gnu.linkonce.sb.*)
    *(.scommon)
    *(.sbss2)
    *(.sbss2.*)
    *(.gnu.linkonce.sb2.*)
    *(.dynbss)
    *(.sbss .sbss.* .bss .bss.*);
    *(.share.mem)
    *(.gnu.linkonce.b.*)
    *(COMMON)
    _bss_end = ABSOLUTE(.);
    . = ALIGN(4);
  } > RWDATA

  .noinit (NOLOAD) : ALIGN(4)
  {
    . = ALIGN(4);
    *(.noinit .noinit.*)
    *(.uninit .uninit.*)
    . = ALIGN(4);
    _noinit_end = .;
  } > RWDATA

  .flash.appdesc : ALIGN(4)
  {
    KEEP(*(.flash.appdesc));
    KEEP(*(.flash.appdesc.*));
  } > RODATA

  .rodata_merge : ALIGN(4)
  {
    . = ALIGN(ALIGNOF(.rodata));
  } > RODATA

  .rodata : ALIGN(4)
  {
    . = ALIGN(4);
    _rodata_start = ABSOLUTE(.);
    *(.rodata .rodata.*)
    *(.srodata .srodata.*)
    . = ALIGN(4);
    _rodata_end = ABSOLUTE(.);
  } > RODATA

  .rodata.wifi : ALIGN(4)
  {
    . = ALIGN(4);
    *(.rodata_wlog_*.*)
    . = ALIGN(4);
  } > RODATA

  INCLUDE "esp_hal_init_sections.x"

  .text : ALIGN(4)
  {
    /* Zone 1: Unified hot Core 0 fast-path server and net-poll routines. */
    . = ALIGN(32);
    _hot_text_start = ABSOLUTE(.);
    *(.hot.text.literal .hot.text.literal.*)
    *(.hot.text.loop)
    *(.hot.text)
    *(.hot.text.pnd)
    *(.hot.text.diag)
    *(.hot.text.tail)
    *(.hot.text.*)
    _hot_text_end = ABSOLUTE(.);

    /* Zone 2: Cold error, OTA, roam, boot-breadcrumb, and fallback paths.
     * Unreferenced during steady-state streaming (never fetched into SPI0 cache),
     * while keeping Zone 4 (`StaMacCore`), Zone 5 (`esp_hal_start_app_core`),
     * and Zone 6 (`libphy`) in their Wave 11 address bands.
     */
    . = ALIGN(32);
    _cold_text_start = ABSOLUTE(.);
    *(.cold.text.literal .cold.text .cold.text.literal.* .cold.text.*)
    _cold_text_end = ABSOLUTE(.);

    /* Zone 3: General application prefix (`klipper-cam-fw`, `smoltcp`, camera
     * crates, `hmac_sha256_vector`) ahead of `StaMacCore` so
     * `handle_tx_done_action` reaches its exact Wave 11 floor address
     * (`0x40155930`) anchored at `0x400ead40` with zero `MAX(...)` padding.
     */
    . = ALIGN(32);
    . = MAX(., 0x400ead40 - 0x400D0020);
    _app_pre_start = ABSOLUTE(.);
    *(
      .literal.*24program_ov2640_over_sccb*
      .literal.*14WifiController*7connectCs*
      .literal._RNvCs*22init_psram_and_run_hil
      .literal._RNvCs*23configure_camera_inputs
      .literal.*37merge_existing_kcfg_role_and_settings*
      .literal.*9HalfDrain18drain_ready_halves*
      .literal.*9HalfDrain7observe*
      .literal.*25core1_write_chunk_to_slot*
      .literal.*10StaMacCore26queue_eth_writer_for_ampdu*
      .literal.*15ExternalWifiDmaE26try_flush_pre_staged_ampdu*
      .literal.*15ExternalWifiDmaE28top_up_ampdu_window_from_wmm*
      .literal.*15ExternalWifiDmaE31retry_or_fallback_ampdu_pending*
      .literal.*15ExternalWifiDmaE25submit_staged_eth_for_vifCs*
      .literal.*37start_p80_zero_copy_snapshot_deferred*
      .literal.*9ApMacCore16handle_assoc_req*
      .literal.*15ExternalWifiDmaE18drain_wmm_tx_queue*
    )
    *(.text.*24program_ov2640_over_sccb*)
    *(.text.*14WifiController*7connectCs*)
    *(.text._RNvCs*22init_psram_and_run_hil)
    *(.text._RNvCs*23configure_camera_inputs)
    *(.text.*37merge_existing_kcfg_role_and_settings*)
    *(.text.*9HalfDrain18drain_ready_halves*)
    *(.text.*9HalfDrain7observe*)
    *(.text.*25core1_write_chunk_to_slot*)
    *(.text.*10StaMacCore26queue_eth_writer_for_ampdu*)
    *(.text.*15ExternalWifiDmaE26try_flush_pre_staged_ampdu*)
    *(.text.*15ExternalWifiDmaE28top_up_ampdu_window_from_wmm*)
    *(.text.*15ExternalWifiDmaE31retry_or_fallback_ampdu_pending*)
    *(.text.*15ExternalWifiDmaE25submit_staged_eth_for_vifCs*)
    *(.text.*37start_p80_zero_copy_snapshot_deferred*)
    *(.text.*9ApMacCore16handle_assoc_req*)
    *(.text.*15ExternalWifiDmaE18drain_wmm_tx_queue*)
    *(.literal.*14klipper_cam_fw* .text.*14klipper_cam_fw*)
    . = ALIGN(32) + 12;
    *(.literal.*7smoltcp* .text.*7smoltcp*)
    *(.literal.*21esp32_cam_conversions* .text.*21esp32_cam_conversions*)
    *(.literal.*12esp32_cam_ll* .text.*12esp32_cam_ll*)
    *(.literal.*13esp32_cam_hal* .text.*13esp32_cam_hal*)
    *(.literal.*17esp32_cam_sensors* .text.*17esp32_cam_sensors*)
    *(.literal.*14esp32_cam_sccb* .text.*14esp32_cam_sccb*)
    *(.literal.*18hmac_sha256_vector* .text.*18hmac_sha256_vector*)
    _app_pre_end = ABSOLUTE(.);

    /* Zone 4: Deterministic `StaMacCore` hot TX/RX handlers anchored onto
     * exact Wave 11 floor addresses (`handle_tx_done_action == 0x40155930`
     * mod 32 == 16; `poll_tick == 0x4015da28` mod 32 == 8) with exact cold
     * functions (`main`, `phy_bridge`) in the 19 KB interval between them
     * (`hot_symbol_shift == 0`).
     */
    . = ALIGN(32);
    _wifi_mac_hot_start = ABSOLUTE(.);
    *(.literal.*StaMacCore21handle_tx_done_action*)
    . = MAX(., 0x40155930 - 0x400D0020);
    _sta_tx_done_start = ABSOLUTE(.);
    *(.text.*StaMacCore21handle_tx_done_action*)
    _sta_tx_done_end = ABSOLUTE(.);
    . = ALIGN(32);
    *(.literal.main .text.main)
    *(.literal.*10phy_bridge* .text.*10phy_bridge*)
    *(.literal.*StaMacCore9poll_tick*)
    . = MAX(., 0x4015da28 - 0x400D0020);
    _sta_poll_tick_start = ABSOLUTE(.);
    *(.text.*StaMacCore9poll_tick*)
    _sta_poll_tick_end = ABSOLUTE(.);
    _wifi_mac_hot_end = ABSOLUTE(.);
    /* Zone 5: Remaining application, Wi-Fi MAC, WPA2, `esp-hal`, and `esp-phy`
     * Flash text (excluding precompiled `libphy` objects).
     */
    . = ALIGN(32) + 32;
    _app_text_start = ABSOLUTE(.);
    *(.literal)
    *(.text.__post_init)
    *(.text.__pre_init)
    *(.literal.esp_hal_start_app_core)
    . = ALIGN(32) + 20;
    *(.text.esp_hal_start_app_core)
    *(.literal.*7esp_phy10enable_phy*)
    . = ALIGN(32) + 24;
    *(.text.*7esp_phy10enable_phy*)
    *(.literal.*11Aes128Key2x14encrypt_rounds*)
    . = ALIGN(32) + 8;
    *(.text.*11Aes128Key2x14encrypt_rounds*)
    *(.literal.*9ApMacCore31try_upsert_* .text.*9ApMacCore31try_upsert_* .literal.*9ApMacCore19release_hw_* .text.*9ApMacCore19release_hw_* .literal.*9ApMacCore16buffer_eth_* .text.*9ApMacCore16buffer_eth_*)
    *(.literal.*26parse_compressed_block_ack* .text.*26parse_compressed_block_ack* .literal.*17process_block_ack* .text.*17process_block_ack*)
    *(.literal.boot_cold .literal.boot_cold.*)
    *(.text.boot_cold.literal .text.boot_cold .text.boot_cold.literal.* .text.boot_cold.*)
    *(
      EXCLUDE_FILE(
        *libphy.a *libesp_wifi_sys_esp32*.rlib *phy.o *phy_chip_v7*.o *phy_fpga_v7*.o
      ) .literal.*
      EXCLUDE_FILE(
        *libphy.a *libesp_wifi_sys_esp32*.rlib *phy.o *phy_chip_v7*.o *phy_fpga_v7*.o
      ) .text
      EXCLUDE_FILE(
        *libphy.a *libesp_wifi_sys_esp32*.rlib *phy.o *phy_chip_v7*.o *phy_fpga_v7*.o
      ) .text.*
    )
    _app_text_end = ABSOLUTE(.);

    /* Zone 6: Contiguous precompiled `libphy.a` / `esp-wifi-sys-esp32` tail zone
     * in Wave 11's `0x401c` address band (within Xtensa +/-512 KB CALL reach of
     * `esp_phy::enable_phy`). Locks Wave 11's exact calibration phases and sizes
     * (`bb_init` 0x0b8 @ mod 32 == 4, `register_chipv7_phy` 0x28f @ mod 32 == 12,
     * `ram_rfcal_pwrctrl` 0x21e @ mod 32 in {0, 12}).
     */
    . = ALIGN(32) + 12;
    _phy_text_start = ABSOLUTE(.);
    INCLUDE "esp_hal_text_radio.x"
    *libesp_wifi_sys_esp32*.rlib:phy_chip_v7.o(
      .literal.register_chipv7_phy .text.register_chipv7_phy
    )
    . = ALIGN(32) + 4;
    *libesp_wifi_sys_esp32*.rlib:phy_chip_v7.o(.literal.* .text .text.*)
    *libesp_wifi_sys_esp32*.rlib:phy.o(.literal.* .text .text.*)
    *libesp_wifi_sys_esp32*.rlib:phy_fpga_v7_cal.o(.literal.* .text .text.*)
    *libesp_wifi_sys_esp32*.rlib:phy_chip_v7_cal.o(.literal.ram_rfcal_pwrctrl)
    . = ALIGN(32) + 28;
    *libesp_wifi_sys_esp32*.rlib:phy_chip_v7_cal.o(.text.ram_rfcal_pwrctrl)
    . = ALIGN(32) + 8;
    *libesp_wifi_sys_esp32*.rlib:phy_chip_v7_cal.o(.literal.* .text .text.*)
    *libesp_wifi_sys_esp32*.rlib:(.literal.* .text .text.*)
    _phy_text_end = ABSOLUTE(.);
  } > ROTEXT

  .rtc_fast.text :
  {
    . = ALIGN(4);
    *(.rtc_fast.literal .rtc_fast.text .rtc_fast.literal.* .rtc_fast.text.*)
    . = ALIGN(4);
  } > RTC_FAST_RWTEXT AT > RODATA

  .rtc_fast.dummy (NOLOAD) :
  {
    _rtc_dummy_start = ABSOLUTE(.);
    . = . + SIZEOF(.rtc_fast.text);
    _rtc_dummy_end = ABSOLUTE(.);
  } > RTC_FAST_RWDATA

  .rtc_fast.data :
  {
    . = ALIGN(4);
    _rtc_fast_data_start = ABSOLUTE(.);
    *(.rtc_fast.data .rtc_fast.data.*)
    _rtc_fast_data_end = ABSOLUTE(.);
    . = ALIGN(4);
  } > RTC_FAST_RWDATA AT > RODATA

  _rtc_fast_sidata = LOADADDR(.rtc_fast.data);

  .rtc_fast.bss (NOLOAD) :
  {
    . = ALIGN(4);
    _rtc_fast_bss_start = ABSOLUTE(.);
    *(.rtc_fast.bss .rtc_fast.bss.*)
    _rtc_fast_bss_end = ABSOLUTE(.);
    . = ALIGN(4);
  } > RTC_FAST_RWDATA

  .rtc_fast.persistent (NOLOAD) :
  {
    . = ALIGN(4);
    _rtc_fast_persistent_start = ABSOLUTE(.);
    *(.rtc_fast.persistent .rtc_fast.persistent.*)
    _rtc_fast_persistent_end = ABSOLUTE(.);
    . = ALIGN(4);
  } > RTC_FAST_RWDATA

  .rtc_slow.text :
  {
    . = ALIGN(4);
    *(.rtc_slow.literal .rtc_slow.text .rtc_slow.literal.* .rtc_slow.text.*)
    . = ALIGN(4);
  } > rtc_slow_seg AT > RODATA

  .rtc_slow.data :
  {
    . = ALIGN(4);
    _rtc_slow_data_start = ABSOLUTE(.);
    *(.rtc_slow.data .rtc_slow.data.*)
    _rtc_slow_data_end = ABSOLUTE(.);
    . = ALIGN(4);
  } > rtc_slow_seg AT > RODATA

  _rtc_slow_sidata = LOADADDR(.rtc_slow.data);

  .rtc_slow.bss (NOLOAD) :
  {
    . = ALIGN(4);
    _rtc_slow_bss_start = ABSOLUTE(.);
    *(.rtc_slow.bss .rtc_slow.bss.*)
    _rtc_slow_bss_end = ABSOLUTE(.);
    . = ALIGN(4);
  } > rtc_slow_seg

  .rtc_slow.persistent (NOLOAD) :
  {
    . = ALIGN(4);
    _rtc_slow_persistent_start = ABSOLUTE(.);
    *(.rtc_slow.persistent .rtc_slow.persistent.*)
    _rtc_slow_persistent_end = ABSOLUTE(.);
    . = ALIGN(4);
  } > rtc_slow_seg

  .stack (NOLOAD) : ALIGN(32)
  {
    _stack_end = ABSOLUTE(.);
    _stack_end_cpu0 = ABSOLUTE(.);
    . = ORIGIN(RWDATA) + LENGTH(RWDATA);
    . = ALIGN(4);
    _stack_start = ABSOLUTE(.);
    _stack_start_cpu0 = ABSOLUTE(.);
  } > RWDATA

  .dram2_uninit (NOLOAD) : ALIGN(4)
  {
    *(.dram2_uninit)
    . = ALIGN(4);
    _dram2_uninit_bss_start = ABSOLUTE(.);
    *(.dram2_uninit_bss .dram2_uninit_bss.*)
    . = ALIGN(4);
    _dram2_uninit_bss_end = ABSOLUTE(.);
  } > dram2_seg

  .espressif.metadata 0 (INFO) :
  {
    KEEP(*(.espressif.metadata));
  }

  .eh_frame 0 (INFO) :
  {
    KEEP(*(.eh_frame));
  }
}

INCLUDE "esp_hal_config.x"
INCLUDE "hal-defaults.x"
"#;

/// Copy of `config::DEFAULT_OTA_TOKEN` (a build script cannot depend on its
/// own crate); `tests/wp09_build_policy.rs` keeps the two in sync.
pub const DEFAULT_OTA_TOKEN: &str = "klipper-cam-ota-2026";

/// Minimum trimmed byte length for a private OTA token on Xtensa release
/// builds.
pub const MIN_OTA_TOKEN_LEN: usize = 16;

/// OTA token variables in the exact 1:1 precedence order of
/// `config::active_ota_token` (first non-empty wins).
pub const OTA_TOKEN_VARS: [&str; 4] = [
    "CAM_OTA_TOKEN",
    "OTA_TOKEN",
    "WIFI_OTA_TOKEN",
    "ESP32_CAM_OTA_TOKEN",
];

/// Every variable read through `option_env!` in `config.rs` or OTA deploy
/// tooling.
pub const WATCHED_ENV_VARS: [&str; 6] = [
    "WIFI_PASS",
    "WIFI_OTA_TOKEN",
    "CAM_OTA_TOKEN",
    "OTA_TOKEN",
    "ESP32_CAM_OTA_TOKEN",
    "WIFI_SSID",
];

/// Returns `Err` with a human-readable reason when an Xtensa release build
/// lacks a usable OTA token or Wi-Fi passphrase.
///
/// Forwards to [`check_release_secrets_with_mode`] with
/// `allow_provisioning_ap = false` for backward compatibility.
///
/// - `target_arch` is `CARGO_CFG_TARGET_ARCH`, `profile` is `PROFILE`.
/// - `allow_open_wifi` mirrors the `allow-open-wifi` feature, which permits
///   an empty `WIFI_PASS`.
/// - `var` looks up an environment variable.
pub fn check_release_secrets(
    target_arch: &str,
    profile: &str,
    allow_open_wifi: bool,
    var: &dyn Fn(&str) -> Option<String>,
) -> Result<(), String> {
    check_release_secrets_with_mode(target_arch, profile, allow_open_wifi, false, var)
}

/// Returns `Err` with a human-readable reason when an Xtensa release build
/// lacks a usable OTA token or Wi-Fi passphrase, accounting for build features.
///
/// - `target_arch` is `CARGO_CFG_TARGET_ARCH`, `profile` is `PROFILE`.
/// - `allow_open_wifi` mirrors the `allow-open-wifi` feature, which permits
///   an empty `WIFI_PASS`.
/// - `allow_provisioning_ap` mirrors the `provisioning-ap` feature, which
///   permits unset/empty `WIFI_PASS` and `WIFI_OTA_TOKEN` at compile time
///   while still strictly rejecting any invalid non-empty value.
/// - `var` looks up an environment variable.
pub fn check_release_secrets_with_mode(
    target_arch: &str,
    profile: &str,
    allow_open_wifi: bool,
    allow_provisioning_ap: bool,
    var: &dyn Fn(&str) -> Option<String>,
) -> Result<(), String> {
    if target_arch != "xtensa" || matches!(profile, "debug" | "test") {
        return Ok(());
    }

    let token = OTA_TOKEN_VARS
        .iter()
        .find_map(|name| var(name).filter(|v| !v.is_empty()).map(|v| (*name, v)));
    match token {
        None => {
            if !allow_provisioning_ap {
                return Err(String::from(
                    "WIFI_OTA_TOKEN is unset or empty; an Xtensa release build needs a private \
                     OTA token (see README, `.env.local`), or enable the `provisioning-ap` \
                     feature",
                ));
            }
        }
        Some((name, value)) => {
            if !value.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
                return Err(format!(
                    "{name} contains whitespace or non-graphic ASCII characters; \
                     an Xtensa release OTA token must use printable ASCII 0x21..=0x7E \
                     without spaces"
                ));
            }
            if value == DEFAULT_OTA_TOKEN {
                return Err(format!(
                    "{name} is the public default OTA token; set a private WIFI_OTA_TOKEN"
                ));
            }
            if value.len() < MIN_OTA_TOKEN_LEN {
                return Err(format!(
                    "{name} is {} bytes; an Xtensa release OTA token must be \
                     at least {MIN_OTA_TOKEN_LEN} bytes",
                    value.len()
                ));
            }
        }
    }

    let pass = var("WIFI_PASS").unwrap_or_default();
    if pass.is_empty() {
        if !allow_open_wifi && !allow_provisioning_ap {
            return Err(String::from(
                "WIFI_PASS is unset or empty; set it, or enable the `allow-open-wifi` or \
                 `provisioning-ap` feature",
            ));
        }
    } else if !(8..=63).contains(&pass.len()) {
        return Err(format!(
            "WIFI_PASS is {} bytes; WPA2-PSK needs 8..=63",
            pass.len()
        ));
    }
    Ok(())
}

/// Replaces `needle` with `replacement` in `haystack`, panicking if `needle`
/// does not occur exactly once so linker-template drift cannot silently no-op.
fn replace_once(haystack: &str, needle: &str, replacement: &str, label: &str) -> String {
    let count = haystack.matches(needle).count();
    assert_eq!(
        count, 1,
        "ESP32 linkall.x template drift for {label}: expected 1 match, found {count}"
    );
    haystack.replacen(needle, replacement, 1)
}

/// Renders the Xtensa ESP32 linker script with deterministic Flash cache-line
/// zones and unconditional SPI0 cache-line `ASSERT` guards on `libphy.a`
/// calibration routines (`bb_init`, `register_chipv7_phy`,
/// `ram_rfcal_pwrctrl`) and `esp_hal_start_app_core`.
pub fn render_esp32_linkall_x(allow_provisioning_ap: bool) -> String {
    let mut script = if allow_provisioning_ap {
        // Keep device (`provisioning-ap`) builds on the monolithic `.text`
        // layout anchored to `Wave 12AC` (`01bec7d`: `7.9%` `ampdu_partial_ba`,
        // `wifi_rx_rescues=0`). Splitting Zone 5 into `.text.app` shifted 562
        // Zone 5 symbols and caused `30–38%` `ampdu_partial_ba` on `15/15` legs.
        String::from(ESP32_LINKALL_X)
    } else {
        // CI placeholder builds (without `provisioning-ap`) isolate Zones 5+6
        // in contiguous `.text.app` so GNU `ld --relax` cannot coalesce literals
        // >256 KiB away back into Zone 3 (`ota`) or Zone 4 (`StaMacCore`).
        // Note: this diverges from the monolithic `provisioning-ap` silicon layout;
        // always audit real device ELFs built with `--features provisioning-ap`.
        let with_text_app = replace_once(
            ESP32_LINKALL_X,
            "    /* Zone 5: Remaining application, Wi-Fi MAC, WPA2, `esp-hal`, and `esp-phy`\n     * Flash text (excluding precompiled `libphy` objects).\n     */\n    . = ALIGN(32) + 32;\n    _app_text_start = ABSOLUTE(.);\n    *(.literal)\n    *(.text.__post_init)\n    *(.text.__pre_init)",
            "    . = ALIGN(32);\n  } > ROTEXT\n\n  .text.app : ALIGN(32)\n  {\n    . = ALIGN(32) + 32;\n    _app_text_start = ABSOLUTE(.);\n    *(.literal)\n    *(.text.__post_init)\n    *(.text.__pre_init)",
            "zone5_text_app_split",
        );
        replace_once(
            &with_text_app,
            "    *libesp_wifi_sys_esp32*.rlib:phy_chip_v7.o(\n      .literal.register_chipv7_phy .text.register_chipv7_phy\n    )",
            "    *libesp_wifi_sys_esp32*.rlib:phy_chip_v7.o(.literal.register_chipv7_phy)\n    . = ALIGN(32) + 12;\n    *libesp_wifi_sys_esp32*.rlib:phy_chip_v7.o(.text.register_chipv7_phy)",
            "register_chipv7_phy_phase",
        )
    };
    script.push_str(concat!(
        "\nASSERT(\n",
        "  !DEFINED(bb_init)\n",
        "    || ((ABSOLUTE(bb_init) & 31) == 4)\n",
        "    || ((ABSOLUTE(bb_init) & 31) == 12),\n",
        "  \"ESP32 SPI0 cache-line guard: bb_init mod 32 must be 4 or 12\"\n",
        ")\n",
    ));
    script.push_str(concat!(
        "ASSERT(\n",
        "  !DEFINED(register_chipv7_phy)\n",
        "    || ((ABSOLUTE(register_chipv7_phy) & 31) == 12)\n",
        "    || ((ABSOLUTE(register_chipv7_phy) & 31) == 20),\n",
        "  \"ESP32 SPI0 cache-line guard: register_chipv7_phy mod 32 must be 12 or 20\"\n",
        ")\n",
    ));
    script.push_str(concat!(
        "ASSERT(\n",
        "  !DEFINED(ram_rfcal_pwrctrl)\n",
        "    || ((ABSOLUTE(ram_rfcal_pwrctrl) & 31) == 0)\n",
        "    || ((ABSOLUTE(ram_rfcal_pwrctrl) & 31) == 12),\n",
        "  \"ESP32 SPI0 cache-line guard: ram_rfcal_pwrctrl mod 32 must be 0 or 12\"\n",
        ")\n",
    ));
    script.push_str(concat!(
        "ASSERT(\n",
        "  !DEFINED(esp_hal_start_app_core)\n",
        "    || ((ABSOLUTE(esp_hal_start_app_core) & 31) == 20)\n",
        "    || ((ABSOLUTE(esp_hal_start_app_core) & 31) == 24),\n",
        "  \"ESP32 SPI0 cache-line guard: esp_hal_start_app_core mod 32 ",
        "must be 20 or 24 (CCMP AES + esp_phy::enable_phy mod 32 in {24, 28})\"\n",
        ")\n",
    ));
    script.push_str(concat!(
        "ASSERT(\n",
        "  (_sta_tx_done_end == _sta_tx_done_start)\n",
        "    || (_sta_tx_done_start == 0x40155930),\n",
        "  \"Wave 11 floor guard: StaMacCore::handle_tx_done_action must anchor at 0x40155930\"\n",
        ")\n",
    ));
    script.push_str(concat!(
        "ASSERT(\n",
        "  (_sta_poll_tick_end == _sta_poll_tick_start)\n",
        "    || (_sta_poll_tick_start == 0x4015da28),\n",
        "  \"Wave 11 floor guard: StaMacCore::poll_tick must anchor at 0x4015da28\"\n",
        ")\n",
    ));
    if allow_provisioning_ap {
        // Upper bound `0x400dc800` allows up to 1,447 B growth past the Wave 12U
        // end (`0x400dc259`); `xtask elf-audit` checks exact hot-symbol shifts.
        script.push_str(concat!(
            "ASSERT(\n",
            "  (_hot_text_end == _hot_text_start)\n",
            "    || ((_hot_text_start == 0x400d0020) && (_hot_text_end <= 0x400dc800)),\n",
            "  \"Wave 13E guard: hot text must stay within 0x400d0020..=0x400dc800\"\n",
            ")\n",
        ));
        script.push_str(concat!(
            "ASSERT(\n",
            "  _cold_text_end <= _app_pre_start,\n",
            "  \"Zone 2 cold text overflowed into Zone 3\"\n",
            ")\n",
        ));
        script.push_str(concat!(
            "ASSERT(\n",
            "  (_app_pre_end == _app_pre_start)\n",
            "    || (_app_pre_start == 0x400ead40),\n",
            "  \"Wave 13 guard: Zone 3 must anchor at 0x400ead40\"\n",
            ")\n",
        ));
    }
    script
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    for name in WATCHED_ENV_VARS {
        println!("cargo:rerun-if-env-changed={name}");
    }

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let profile = env::var("PROFILE").unwrap_or_default();
    let allow_open_wifi = env::var_os("CARGO_FEATURE_ALLOW_OPEN_WIFI").is_some();
    let allow_provisioning_ap = env::var_os("CARGO_FEATURE_PROVISIONING_AP").is_some();
    let lookup = |name: &str| env::var(name).ok();

    if let Err(reason) = check_release_secrets_with_mode(
        &target_arch,
        &profile,
        allow_open_wifi,
        allow_provisioning_ap,
        &lookup,
    ) {
        panic!("klipper-cam-fw release build refused: {reason}");
    }

    if target_arch == "xtensa" {
        let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR must be set by Cargo"));
        let script = render_esp32_linkall_x(allow_provisioning_ap);
        fs::write(out_dir.join("linkall.x"), script).expect("failed to write ESP32 linkall.x");
        println!("cargo:rustc-link-search={}", out_dir.display());
    }
}
