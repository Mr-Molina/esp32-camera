//! WP-09 / BUILD-07: host tests for the `build.rs` release secret gate.
//!
//! The build script is compiled into this test as a module so its policy
//! function runs on the host without an Xtensa toolchain.

#![forbid(unsafe_code)]

#[path = "../build.rs"]
#[allow(dead_code)]
mod build_script;

use build_script::{check_release_secrets, check_release_secrets_with_mode};

fn env_of<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |key| {
        pairs
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| (*v).to_string())
    }
}

const GOOD: &[(&str, &str)] = &[
    ("WIFI_PASS", "correct-horse-battery"),
    ("WIFI_OTA_TOKEN", "a-long-random-secret"),
];

#[test]
fn host_and_debug_builds_need_no_secrets() {
    let none = env_of(&[]);
    assert_eq!(
        check_release_secrets("x86_64", "debug", false, &none),
        Ok(())
    );
    assert_eq!(
        check_release_secrets("x86_64", "release", false, &none),
        Ok(())
    );
    assert_eq!(
        check_release_secrets("aarch64", "release", false, &none),
        Ok(())
    );
    assert_eq!(
        check_release_secrets("xtensa", "debug", false, &none),
        Ok(())
    );
}

#[test]
fn xtensa_release_with_secrets_passes() {
    assert_eq!(
        check_release_secrets("xtensa", "release", false, &env_of(GOOD)),
        Ok(())
    );
}

#[test]
fn xtensa_release_without_token_fails() {
    let env = env_of(&[("WIFI_PASS", "correct-horse-battery")]);
    let err = check_release_secrets("xtensa", "release", false, &env).expect_err("must fail");
    assert!(err.contains("WIFI_OTA_TOKEN"), "{err}");

    let empty = env_of(&[
        ("WIFI_PASS", "correct-horse-battery"),
        ("WIFI_OTA_TOKEN", ""),
    ]);
    assert!(check_release_secrets("xtensa", "release", false, &empty).is_err());
}

#[test]
fn xtensa_release_with_default_token_fails() {
    let env = env_of(&[
        ("WIFI_PASS", "correct-horse-battery"),
        ("WIFI_OTA_TOKEN", klipper_cam_fw::DEFAULT_OTA_TOKEN),
    ]);
    let err = check_release_secrets("xtensa", "release", false, &env).expect_err("must fail");
    assert!(err.contains("default"), "{err}");
}

#[test]
fn token_aliases_follow_firmware_precedence() {
    // `CAM_OTA_TOKEN` and `OTA_TOKEN` override `WIFI_OTA_TOKEN` in
    // `config::active_ota_token`, so the gate checks the same winner.
    let alias = env_of(&[
        ("WIFI_PASS", "correct-horse-battery"),
        ("CAM_OTA_TOKEN", "a-long-random-secret"),
    ]);
    assert_eq!(
        check_release_secrets("xtensa", "release", false, &alias),
        Ok(())
    );
    let shadowed = env_of(&[
        ("WIFI_PASS", "correct-horse-battery"),
        ("CAM_OTA_TOKEN", klipper_cam_fw::DEFAULT_OTA_TOKEN),
        ("WIFI_OTA_TOKEN", "a-long-random-secret"),
    ]);
    assert!(check_release_secrets("xtensa", "release", false, &shadowed).is_err());
}

#[test]
fn xtensa_release_without_wifi_pass_fails_unless_open_allowed() {
    let env = env_of(&[("WIFI_OTA_TOKEN", "a-long-random-secret")]);
    let err = check_release_secrets("xtensa", "release", false, &env).expect_err("must fail");
    assert!(err.contains("WIFI_PASS"), "{err}");

    let empty = env_of(&[
        ("WIFI_PASS", ""),
        ("WIFI_OTA_TOKEN", "a-long-random-secret"),
    ]);
    assert!(check_release_secrets("xtensa", "release", false, &empty).is_err());
    assert_eq!(
        check_release_secrets("xtensa", "release", true, &empty),
        Ok(())
    );
}

#[test]
fn xtensa_release_rejects_bad_passphrase_length() {
    let long = "p".repeat(70);
    let env_long = [("WIFI_PASS", long.as_str()), ("WIFI_OTA_TOKEN", "secret-x")];
    assert!(check_release_secrets("xtensa", "release", true, &env_of(&env_long)).is_err());
    let env_short = [("WIFI_PASS", "1234567"), ("WIFI_OTA_TOKEN", "secret-x")];
    assert!(check_release_secrets("xtensa", "release", true, &env_of(&env_short)).is_err());
}

#[test]
fn default_token_copy_matches_firmware() {
    assert_eq!(
        build_script::DEFAULT_OTA_TOKEN,
        klipper_cam_fw::DEFAULT_OTA_TOKEN
    );
    assert_eq!(
        build_script::OTA_TOKEN_VARS,
        klipper_cam_fw::config::OTA_TOKEN_VARS,
        "build.rs and config::active_ota_token must check the exact same variables in order"
    );
}

#[test]
fn m027_rejects_whitespace_and_non_graphic_ascii_tokens() {
    for bad_token in [
        "  valid-16-byte-tk  ",
        " valid-16-byte-tk",
        "valid-16-byte-tk ",
        "valid 16 byte tk!",
        "                ",
        "\tvalid-16-byte-tk",
        "valid-16-byte-tk\n",
        "valid-16-byte-\u{00A0}k",
    ] {
        let pairs = [
            ("WIFI_PASS", "correct-horse-battery"),
            ("WIFI_OTA_TOKEN", bad_token),
        ];
        let env = env_of(&pairs);
        assert!(
            check_release_secrets("xtensa", "release", false, &env).is_err(),
            "build.rs must reject whitespace/non-graphic token: {bad_token:?}"
        );
    }

    // ESP32_CAM_OTA_TOKEN is in both build.rs::OTA_TOKEN_VARS and
    // config::active_ota_token() (1:1 parity).
    let alias = env_of(&[
        ("WIFI_PASS", "correct-horse-battery"),
        ("ESP32_CAM_OTA_TOKEN", "my-20-char-secret-tk"),
    ]);
    assert_eq!(
        check_release_secrets("xtensa", "release", false, &alias),
        Ok(())
    );
}

/// The CI xtensa job supplies placeholder credentials so this gate lets the
/// size-gate build through. Read them out of the workflow file itself, so
/// the workflow and the policy cannot drift apart without this failing.
#[test]
fn ci_placeholder_secrets_satisfy_the_release_gate() {
    const WORKFLOW: &str = include_str!("../../../.github/workflows/rust.yml");

    let value_of = |key: &str| -> String {
        WORKFLOW
            .lines()
            .map(str::trim)
            .find_map(|line| {
                line.strip_prefix(key)
                    .and_then(|rest| rest.strip_prefix(':'))
            })
            .map(|v| v.trim().to_string())
            .unwrap_or_else(|| panic!("{key} is not set in .github/workflows/rust.yml"))
    };
    let pass = value_of("WIFI_PASS");
    let token = value_of("WIFI_OTA_TOKEN");

    assert_ne!(
        token,
        build_script::DEFAULT_OTA_TOKEN,
        "CI must not use the public default token"
    );
    assert!(
        (8..=63).contains(&pass.len()),
        "CI WIFI_PASS must satisfy the WPA2-PSK length rule"
    );

    let pairs = [
        ("WIFI_PASS", pass.as_str()),
        ("WIFI_OTA_TOKEN", token.as_str()),
    ];
    let ci = env_of(&pairs);
    assert_eq!(
        check_release_secrets("xtensa", "release", false, &ci),
        Ok(()),
        "the xtensa CI job's placeholders must pass the gate"
    );
}

#[test]
fn provisioning_ap_permits_unset_and_empty_secrets_on_xtensa_release() {
    let none = env_of(&[]);
    assert_eq!(
        check_release_secrets_with_mode("xtensa", "release", false, true, &none),
        Ok(())
    );

    let both_empty = env_of(&[("WIFI_PASS", ""), ("WIFI_OTA_TOKEN", "")]);
    assert_eq!(
        check_release_secrets_with_mode("xtensa", "release", false, true, &both_empty),
        Ok(())
    );

    let empty_pass_valid_token = env_of(&[
        ("WIFI_PASS", ""),
        ("WIFI_OTA_TOKEN", "a-long-random-secret"),
    ]);
    assert_eq!(
        check_release_secrets_with_mode("xtensa", "release", false, true, &empty_pass_valid_token),
        Ok(())
    );

    let valid_pass_unset_token = env_of(&[("WIFI_PASS", "correct-horse-battery")]);
    assert_eq!(
        check_release_secrets_with_mode("xtensa", "release", false, true, &valid_pass_unset_token),
        Ok(())
    );

    assert_eq!(
        check_release_secrets_with_mode("xtensa", "release", false, true, &env_of(GOOD)),
        Ok(())
    );
}

#[test]
fn provisioning_ap_still_rejects_invalid_non_empty_tokens() {
    let default_tok = env_of(&[("WIFI_OTA_TOKEN", klipper_cam_fw::DEFAULT_OTA_TOKEN)]);
    let err = check_release_secrets_with_mode("xtensa", "release", false, true, &default_tok)
        .expect_err("default token must be rejected even under provisioning-ap");
    assert!(err.contains("default"), "{err}");

    let shadowed_default = env_of(&[
        ("CAM_OTA_TOKEN", klipper_cam_fw::DEFAULT_OTA_TOKEN),
        ("WIFI_OTA_TOKEN", "a-long-random-secret"),
    ]);
    assert!(
        check_release_secrets_with_mode("xtensa", "release", false, true, &shadowed_default)
            .is_err()
    );

    let short_tok = env_of(&[("WIFI_OTA_TOKEN", "123456789012345")]);
    let err = check_release_secrets_with_mode("xtensa", "release", false, true, &short_tok)
        .expect_err("15-byte token must be rejected even under provisioning-ap");
    assert!(err.contains("16"), "{err}");

    for bad_token in [
        "  valid-16-byte-tk  ",
        " valid-16-byte-tk",
        "valid-16-byte-tk ",
        "valid 16 byte tk!",
        "                ",
        "\tvalid-16-byte-tk",
        "valid-16-byte-tk\n",
        "valid-16-byte-\u{00A0}k",
    ] {
        let pairs = [("WIFI_OTA_TOKEN", bad_token)];
        let env = env_of(&pairs);
        assert!(
            check_release_secrets_with_mode("xtensa", "release", false, true, &env).is_err(),
            "provisioning-ap must reject whitespace/non-graphic token: {bad_token:?}"
        );
    }
}

#[test]
fn provisioning_ap_still_rejects_bad_non_empty_wifi_pass() {
    let short_pass = env_of(&[("WIFI_PASS", "1234567")]);
    let err = check_release_secrets_with_mode("xtensa", "release", false, true, &short_pass)
        .expect_err("short non-empty WIFI_PASS must be rejected");
    assert!(err.contains("8..=63"), "{err}");

    let long_64 = "p".repeat(64);
    let long_pairs = [("WIFI_PASS", long_64.as_str())];
    let err =
        check_release_secrets_with_mode("xtensa", "release", false, true, &env_of(&long_pairs))
            .expect_err("64-byte WIFI_PASS must be rejected");
    assert!(err.contains("8..=63"), "{err}");

    let min_valid = env_of(&[("WIFI_PASS", "12345678")]);
    assert_eq!(
        check_release_secrets_with_mode("xtensa", "release", false, true, &min_valid),
        Ok(())
    );

    let max_63 = "p".repeat(63);
    let max_pairs = [("WIFI_PASS", max_63.as_str())];
    assert_eq!(
        check_release_secrets_with_mode("xtensa", "release", false, true, &env_of(&max_pairs)),
        Ok(())
    );
}

#[test]
fn provisioning_ap_disabled_retains_strict_rejections() {
    let none = env_of(&[]);
    assert!(check_release_secrets_with_mode("xtensa", "release", false, false, &none).is_err());

    let no_token = env_of(&[("WIFI_PASS", "correct-horse-battery")]);
    let err = check_release_secrets_with_mode("xtensa", "release", false, false, &no_token)
        .expect_err("missing token must fail when provisioning-ap is disabled");
    assert!(err.contains("WIFI_OTA_TOKEN"), "{err}");

    let no_pass = env_of(&[("WIFI_OTA_TOKEN", "a-long-random-secret")]);
    let err = check_release_secrets_with_mode("xtensa", "release", false, false, &no_pass)
        .expect_err("missing pass must fail when provisioning-ap and allow-open-wifi are disabled");
    assert!(err.contains("WIFI_PASS"), "{err}");

    assert_eq!(
        check_release_secrets_with_mode("xtensa", "release", true, false, &no_pass),
        Ok(())
    );
    assert!(check_release_secrets_with_mode("xtensa", "release", true, false, &none).is_err());
}

#[test]
fn ota_only_status_reports_camera_state_and_accepts_ota_update() {
    use klipper_cam_fw::{
        CameraDriver, EspImageHeader, HttpResponseView, KlipperCamConfig, KlipperCamServer,
        ServerPort, SliceWriter,
    };

    const POLICY_OTA_TOKEN: &str = "ota-only-policy-token-2026";
    let mut cfg = KlipperCamConfig::WROVER_KIT_HD;
    cfg.ota_token = POLICY_OTA_TOKEN;
    let mut server = KlipperCamServer::new(cfg, CameraDriver::new_hd_default());
    let mut resp_buf = [0u8; 2048];

    let status_resp = server
        .handle_raw_request(
            ServerPort::Control,
            b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
            &mut resp_buf,
        )
        .expect("GET /status must succeed");
    let status_view = HttpResponseView::parse(status_resp).expect("parse /status");
    assert_eq!(status_view.status_code, 200);
    let status_json = core::str::from_utf8(status_view.body).expect("utf-8 status JSON");
    assert!(
        status_json.contains("\"stream_active\":false"),
        "expected stream_active=false in {status_json}"
    );
    #[cfg(feature = "ota-only")]
    assert!(
        status_json.contains("\"camera_enabled\":false"),
        "ota-only must report camera_enabled=false in {status_json}"
    );
    #[cfg(not(feature = "ota-only"))]
    assert!(
        status_json.contains("\"camera_enabled\":true"),
        "default mode must report camera_enabled=true in {status_json}"
    );

    let ota_payload = EspImageHeader::minimal_valid_image_64();
    let mut req_buf = [0u8; 256];
    let req_len = {
        let mut w = SliceWriter::new(&mut req_buf);
        w.write_str_checked("POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\nX-OTA-Token: ")
            .expect("hdr");
        w.write_str_checked(POLICY_OTA_TOKEN).expect("tok");
        w.write_str_checked("\r\nContent-Length: 96\r\n\r\n")
            .expect("cl");
        w.write_bytes(&ota_payload).expect("payload");
        w.written_len()
    };
    let ota_resp = server
        .handle_raw_request(ServerPort::Control, &req_buf[..req_len], &mut resp_buf)
        .expect("POST /update must succeed");
    let ota_view = HttpResponseView::parse(ota_resp).expect("parse /update");
    assert_eq!(ota_view.status_code, 200);
    assert!(server.is_reboot_scheduled());
}

#[test]
fn esp32_linkall_guards_ccmp_and_libphy_cache_phase() {
    for allow_provisioning_ap in [false, true] {
        let script = build_script::render_esp32_linkall_x(allow_provisioning_ap);
        for sym in [
            "bb_init",
            "register_chipv7_phy",
            "ram_rfcal_pwrctrl",
            "esp_hal_start_app_core",
        ] {
            assert!(
                script.contains(&format!("ABSOLUTE({sym}) & 31")),
                "linker script must guard {sym} mod 32 against SPI0 cache shifts"
            );
        }
        assert!(
            !script.contains(". = . + 52;"),
            "fragile Wave 11 magic offset `. = . + 52;` must be eliminated"
        );
        assert!(
            !script.contains(". = 0x0ff8;"),
            "fragile hardcoded `. = 0x0ff8;` DRAM offset must be eliminated"
        );
        let excl_lit = concat!(
            "EXCLUDE_FILE(\n        *libphy.a *libesp_wifi_sys_esp32*.rlib ",
            "*phy.o *phy_chip_v7*.o *phy_fpga_v7*.o\n      ) .literal.*"
        );
        let excl_txt = concat!(
            "EXCLUDE_FILE(\n        *libphy.a *libesp_wifi_sys_esp32*.rlib ",
            "*phy.o *phy_chip_v7*.o *phy_fpga_v7*.o\n      ) .text.*"
        );
        assert!(
            script.contains(excl_lit) && script.contains(excl_txt),
            "general text zone must exclude libphy from .literal.* and .text.*"
        );
        let hot_pos = script
            .find(concat!(
                "*(.hot.text.literal .hot.text.literal.*)\n",
                "    *(.hot.text.loop)\n",
                "    *(.hot.text)\n",
                "    *(.hot.text.pnd)\n",
                "    *(.hot.text.diag)\n",
                "    *(.hot.text.tail)\n",
                "    *(.hot.text.*)"
            ))
            .expect("missing .hot.text zone");
        let cold_pos = script
            .find("*(.cold.text.literal .cold.text .cold.text.literal.* .cold.text.*)")
            .expect("missing .cold.text zone");
        let pre_pos = script
            .find("_app_pre_start = ABSOLUTE(.);")
            .expect("missing app prefix zone");
        let mac_hot_pos = script
            .find("*(.text.*StaMacCore21handle_tx_done_action*)")
            .expect("missing StaMacCore hot anchor zone");
        assert!(
            script.contains("*(.text.*StaMacCore9poll_tick*)")
                && script.contains(". = MAX(., 0x40155930 - 0x400D0020);")
                && script.contains(". = MAX(., 0x4015da28 - 0x400D0020);")
                && script.contains("_sta_tx_done_start == 0x40155930")
                && script.contains("_sta_poll_tick_start == 0x4015da28"),
            "StaMacCore hot anchor zone must pin exact Wave 11 floor addresses"
        );
        let app_pos = script
            .find("_app_text_start = ABSOLUTE(.);")
            .expect("missing general app text zone");
        let phy_pos = script
            .find("_phy_text_start = ABSOLUTE(.);")
            .expect("missing contiguous tail libphy zone");
        let phy_v7 = "*libesp_wifi_sys_esp32*.rlib:phy_chip_v7.o(.literal.* .text .text.*)";
        let phy_cal = "*libesp_wifi_sys_esp32*.rlib:phy_chip_v7_cal.o(.literal.* .text .text.*)";
        let phy_rest = "*libesp_wifi_sys_esp32*.rlib:(.literal.* .text .text.*)";
        if allow_provisioning_ap {
            let reg_phy = concat!(
                "*libesp_wifi_sys_esp32*.rlib:phy_chip_v7.o(\n",
                "      .literal.register_chipv7_phy .text.register_chipv7_phy\n    )"
            );
            assert!(
                !script.contains(".text.app : ALIGN(32)"),
                "provisioning-ap device build must keep monolithic Wave 12AC .text layout"
            );
            assert!(
                script.contains(reg_phy)
                    && script.contains(phy_v7)
                    && script.contains(phy_cal)
                    && script.contains(phy_rest),
                "libphy tail zone must keep libphy archive members intact"
            );
        } else {
            let reg_phy = concat!(
                "*libesp_wifi_sys_esp32*.rlib:phy_chip_v7.o(.literal.register_chipv7_phy)\n",
                "    . = ALIGN(32) + 12;\n",
                "    *libesp_wifi_sys_esp32*.rlib:phy_chip_v7.o(.text.register_chipv7_phy)"
            );
            let app_core_pin = concat!(
                "*(.literal.esp_hal_start_app_core)\n",
                "    . = ALIGN(32) + 20;\n",
                "    *(.text.esp_hal_start_app_core)"
            );
            let enable_phy_pin = concat!(
                "*(.literal.*7esp_phy10enable_phy*)\n",
                "    . = ALIGN(32) + 24;\n",
                "    *(.text.*7esp_phy10enable_phy*)"
            );
            assert!(
                script.contains(".text.app : ALIGN(32)")
                    && script.contains("    . = ALIGN(32);\n  } > ROTEXT")
                    && script.contains(app_core_pin)
                    && script.contains(enable_phy_pin),
                "CI build must isolate Zones 5+6 in contiguous .text.app and pin app-core/enable_phy phases"
            );
            assert!(
                script.contains(reg_phy)
                    && script.contains(phy_v7)
                    && script.contains(phy_cal)
                    && script.contains(phy_rest),
                "libphy tail zone must keep libphy archive members intact"
            );
        }
        let aes_encrypt_pin = concat!(
            "*(.literal.*11Aes128Key2x14encrypt_rounds*)\n",
            "    . = ALIGN(32) + 8;\n",
            "    *(.text.*11Aes128Key2x14encrypt_rounds*)"
        );
        let boot_cold_lit = "*(.literal.boot_cold .literal.boot_cold.*)";
        let boot_cold_pin = concat!(
            "*(.text.boot_cold.literal .text.boot_cold ",
            ".text.boot_cold.literal.* .text.boot_cold.*)"
        );
        let rfcal_pin = concat!(
            "*libesp_wifi_sys_esp32*.rlib:phy_chip_v7_cal.o(.literal.ram_rfcal_pwrctrl)\n",
            "    . = ALIGN(32) + 28;\n",
            "    *libesp_wifi_sys_esp32*.rlib:phy_chip_v7_cal.o(.text.ram_rfcal_pwrctrl)"
        );
        assert!(
            script.contains(aes_encrypt_pin)
                && script.contains(boot_cold_lit)
                && script.contains(boot_cold_pin)
                && script.contains(rfcal_pin),
            "Zone 5/6 must pin Aes128Key2x/ram_rfcal_pwrctrl phases and collect .literal.boot_cold"
        );
        assert!(
            script.find(boot_cold_lit) < script.find(boot_cold_pin),
            ".literal.boot_cold must precede .text.boot_cold for Xtensa l32r reach"
        );
        assert!(
            hot_pos < cold_pos
                && cold_pos < pre_pos
                && pre_pos < mac_hot_pos
                && mac_hot_pos < app_pos
                && app_pos < phy_pos,
            "Flash zones must stay ordered: hot < cold < app_pre < wifi_mac_hot < app < libphy"
        );
    }
}

#[test]
fn esp32_linkall_zone3_anchor_cold_guard_and_zone5_single_catchall() {
    let device_script = build_script::render_esp32_linkall_x(true);
    assert!(
        device_script.contains(". = MAX(., 0x400ead40 - 0x400D0020);")
            && device_script.contains("_app_pre_start == 0x400ead40"),
        "provisioning-ap device build must anchor Zone 3 at 0x400ead40"
    );
    assert!(
        device_script.contains("ASSERT(\n  _cold_text_end <= _app_pre_start,"),
        "provisioning-ap device build must guard against Zone 2 overflowing into Zone 3"
    );

    let zone1_rule = concat!(
        "*(.hot.text.literal .hot.text.literal.*)\n",
        "    *(.hot.text.loop)\n",
        "    *(.hot.text)\n",
        "    *(.hot.text.pnd)\n",
        "    *(.hot.text.diag)\n",
        "    *(.hot.text.tail)\n",
        "    *(.hot.text.*)"
    );
    let zone3_required_order = [
        "*24program_ov2640_over_sccb*",
        "*14WifiController*7connectCs*",
        "_RNvCs*22init_psram_and_run_hil",
        "_RNvCs*23configure_camera_inputs",
        "*37merge_existing_kcfg_role_and_settings*",
        "*9HalfDrain18drain_ready_halves*",
        "*9HalfDrain7observe*",
        "*25core1_write_chunk_to_slot*",
        "*10StaMacCore26queue_eth_writer_for_ampdu*",
        "*15ExternalWifiDmaE26try_flush_pre_staged_ampdu*",
        "*15ExternalWifiDmaE28top_up_ampdu_window_from_wmm*",
        "*15ExternalWifiDmaE31retry_or_fallback_ampdu_pending*",
        "*15ExternalWifiDmaE25submit_staged_eth_for_vifCs*",
        "*37start_p80_zero_copy_snapshot_deferred*",
        "*9ApMacCore16handle_assoc_req*",
        "*15ExternalWifiDmaE18drain_wmm_tx_queue*",
        "*(.literal.*14klipper_cam_fw* .text.*14klipper_cam_fw*)",
        ". = ALIGN(32) + 12;",
        "*(.literal.*7smoltcp* .text.*7smoltcp*)",
        "*(.literal.*18hmac_sha256_vector* .text.*18hmac_sha256_vector*)",
    ];
    let zone5_ba_pin = concat!(
        "*(.literal.*26parse_compressed_block_ack* .text.*26parse_compressed_block_ack* ",
        ".literal.*17process_block_ack* .text.*17process_block_ack*)"
    );

    // Zone 5 catch-all must stay inside a single `*(...)` statement so GNU `ld`
    // interleaves `.literal.*` and `.text.*` per object file (prevents -256 KB
    // Xtensa `l32r` out-of-range relocations).
    let single_catchall = concat!(
        "    *(\n",
        "      EXCLUDE_FILE(\n",
        "        *libphy.a *libesp_wifi_sys_esp32*.rlib *phy.o *phy_chip_v7*.o *phy_fpga_v7*.o\n",
        "      ) .literal.*\n",
        "      EXCLUDE_FILE(\n",
        "        *libphy.a *libesp_wifi_sys_esp32*.rlib *phy.o *phy_chip_v7*.o *phy_fpga_v7*.o\n",
        "      ) .text\n",
        "      EXCLUDE_FILE(\n",
        "        *libphy.a *libesp_wifi_sys_esp32*.rlib *phy.o *phy_chip_v7*.o *phy_fpga_v7*.o\n",
        "      ) .text.*\n",
        "    )"
    );
    for allow_provisioning_ap in [false, true] {
        let script = build_script::render_esp32_linkall_x(allow_provisioning_ap);
        assert!(
            script.contains(zone1_rule),
            "Zone 1 must order loop < pnd < diag < tail (allow_provisioning_ap={allow_provisioning_ap})"
        );
        let z3_start = script
            .find("_app_pre_start = ABSOLUTE(.);")
            .expect("z3 start");
        let z3_end = script.find("_app_pre_end = ABSOLUTE(.);").expect("z3 end");
        let z3_slice = &script[z3_start..z3_end];
        let mut cursor = 0;
        for pat in zone3_required_order {
            let rel = z3_slice[cursor..].find(pat).unwrap_or_else(|| {
                panic!("Zone 3 missing `{pat}` in order (allow_provisioning_ap={allow_provisioning_ap})")
            });
            cursor += rel + pat.len();
        }
        let aes_pos = script
            .find("*(.text.*11Aes128Key2x14encrypt_rounds*)")
            .expect("aes");
        let ba_pos = script.find(zone5_ba_pin).expect("zone5 ba pin");
        let boot_cold_pos = script
            .find("*(.literal.boot_cold .literal.boot_cold.*)")
            .expect("boot_cold");
        assert!(
            aes_pos < ba_pos && ba_pos < boot_cold_pos,
            "Zone 5 BA pin must sit between Aes128Key2x::encrypt_rounds and boot_cold \
             (allow_provisioning_ap={allow_provisioning_ap})"
        );
        assert_eq!(
            script.matches(single_catchall).count(),
            1,
            "Zone 5 catch-all must keep .literal.*/.text/.text.* in one statement \
             (allow_provisioning_ap={allow_provisioning_ap})"
        );
    }
}
