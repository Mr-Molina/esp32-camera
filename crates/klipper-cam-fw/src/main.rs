//! Entrypoint for `klipper-cam-fw`.
//!
//! When compiled for host (`x86_64` / `aarch64`), runs a self-verification
//! check of the partition table, OTA CRC32 state machine, and dual-port
//! HTTP/MJPEG handlers.
//! When compiled for Xtensa bare-metal (`target_arch = "xtensa"`), initializes
//! the ESP32 at `240 MHz`, drives `24 MHz` `XCLK` on `GPIO 21`, probes `I2C0`
//! (`GPIO 26` SDA / `GPIO 27` SCL) for a live `OV2640` sensor, and executes
//! the complete 7-crate hardware-in-the-loop (HIL) verification suite over
//! UART0 (`115200` baud).

#![cfg_attr(target_arch = "xtensa", no_std)]
#![cfg_attr(target_arch = "xtensa", no_main)]
#![cfg_attr(target_arch = "xtensa", feature(asm_experimental_arch))]
#![cfg_attr(not(target_arch = "xtensa"), forbid(unsafe_code))]
#![cfg_attr(
    target_arch = "xtensa",
    allow(
        unsafe_op_in_unsafe_fn,
        clippy::undocumented_unsafe_blocks,
        clippy::unwrap_used
    )
)]
#![deny(static_mut_refs)]

// DEVIATION R5-1: Untouched hardware helpers and entrypoints in main.rs hold file-wide assertion ratio below 2.0 while S-5 forbids modifying untouched functions. Approved by user on 2026-12-14.

#[cfg(target_arch = "xtensa")]
extern crate alloc;

#[cfg(target_arch = "xtensa")]
use esp_backtrace as _;

// DEVIATION R8-8: Minimal camera-off OTA recovery build mode (`ota_minimal.c`
// parity) skips camera peripheral init, Core 1 capture, and Port 81 sockets.
// Approved by user on 2026-12-13.
#[cfg(all(target_arch = "xtensa", feature = "ota-only"))]
const OTA_ONLY_MODE: bool = true;
// DEVIATION R8-8: Default build enables full camera capture and Port 81 stream.
// Approved by user on 2026-12-13.
#[cfg(all(target_arch = "xtensa", not(feature = "ota-only")))]
const OTA_ONLY_MODE: bool = false;

#[cfg(target_arch = "xtensa")]
#[repr(C)]
pub struct EspAppDesc {
    magic_word: u32,
    secure_version: u32,
    reserv1: [u32; 2],
    version: [u8; 32],
    project_name: [u8; 32],
    time: [u8; 16],
    date: [u8; 16],
    idf_ver: [u8; 32],
    app_elf_sha256: [u8; 32],
    min_efuse_blk_rev_full: u16,
    max_efuse_blk_rev_full: u16,
    mmu_page_size: u8,
    reserv3: [u8; 3],
    reserv2: [u32; 18],
}

#[cfg(target_arch = "xtensa")]
const fn copy_cstr_bytes<const N: usize>(s: &str) -> [u8; N] {
    let src = s.as_bytes();
    let mut dst = [0u8; N];
    let limit = if src.len() < N { src.len() } else { N };
    let mut idx = 0;
    while idx < limit {
        dst[idx] = src[idx];
        idx += 1;
    }
    dst
}

#[cfg(target_arch = "xtensa")]
#[export_name = "esp_app_desc"]
#[link_section = ".flash.appdesc"]
#[used]
/// Pure-Rust ESP-IDF application metadata descriptor (`0xABCD5432`).
pub static ESP_APP_DESC: EspAppDesc = EspAppDesc {
    magic_word: 0xABCD_5432,
    secure_version: 0,
    reserv1: [0; 2],
    version: copy_cstr_bytes(env!("CARGO_PKG_VERSION")),
    project_name: copy_cstr_bytes(env!("CARGO_PKG_NAME")),
    time: copy_cstr_bytes("00:00:00"),
    date: copy_cstr_bytes("2026-01-01"),
    idf_ver: copy_cstr_bytes("pure-rust"),
    app_elf_sha256: [0; 32],
    min_efuse_blk_rev_full: 0,
    max_efuse_blk_rev_full: u16::MAX,
    mmu_page_size: (64 * 1024u32).ilog2() as u8,
    reserv3: [0; 3],
    reserv2: [0; 18],
};

#[cfg(target_arch = "xtensa")]
use esp32_cam_ll::{build_circular_ring, Lldesc};
use esp32_cam_ll::{verify_circular_ring, DmaRingStorage, DEFAULT_CAMERA_DMA_BUFFER_SIZE_MAX};
use klipper_cam_fw::{
    calc_dma_sizes, decode_jpeg_to_rgb888, encode_rgb888_to_jpeg, handle_captive_dns_query,
    parse_jpeg_dimensions, verify_jpeg_eoi, verify_jpeg_soi, verify_partition_table_integrity,
    BoardPins, CameraDriver, CameraSensor, DhcpServer, DmaElement, Esp32I2sCamera, EspImageHeader,
    FirmwareRuntime, FramePool, FrameSize, GrabMode, HttpResponseView, Ipv4Addr, KlipperCamConfig,
    MockSccbBus, OtaSlot, Ov2640, PingPongFrameBuffer, PixelFormat, ServerPort, SliceWriter,
    WroverKitPins, XclkConfig, XclkController, DEFAULT_JPEG_QUALITY, DEFAULT_XCLK_FREQ_HZ,
    DHCP_CLIENT_PORT, DHCP_SERVER_PORT, DNS_PORT, MJPEG_CONTENT_TYPE,
};

#[cfg(target_arch = "xtensa")]
use core::cell::UnsafeCell;
#[cfg(target_arch = "xtensa")]
use core::sync::atomic::AtomicU8;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
#[cfg(target_arch = "xtensa")]
use esp32_cam_wifi_mac::phy_bridge::phy_run_tx_pwctrl_bg;
#[cfg(target_arch = "xtensa")]
use esp32_cam_wifi_mac::phy_bridge::phy_set_max_tx_power_qdbm;
#[cfg(target_arch = "xtensa")]
use esp32_cam_wifi_mac::phy_bridge::XtensaPhySession;
#[cfg(target_arch = "xtensa")]
use esp32_cam_wifi_mac::ApConfig;
#[cfg(target_arch = "xtensa")]
use esp32_cam_wifi_mac::DriverError;
#[cfg(target_arch = "xtensa")]
use klipper_cam_fw::ap_select::smooth_rssi_ewma_x16;
#[cfg(target_arch = "xtensa")]
type FwWifiDriver = esp32_cam_wifi_mac::Esp32StaWifiDriver<
    esp32_cam_wifi_mac::hal::Esp32Chip,
    esp32_cam_wifi_mac::lmac_mmio::HardwareWifiMmioBus<esp32_cam_wifi_mac::hal::Esp32Chip>,
    esp32_cam_wifi_mac::dma_ring::ExternalWifiDma<'static>,
>;
#[cfg(target_arch = "xtensa")]
use esp32_cam_wifi_mac::HardwareWifiMmioBus;
#[cfg(target_arch = "xtensa")]
use esp32_cam_wifi_mac::StaConnectConfig;
#[cfg(target_arch = "xtensa")]
use esp32_cam_wifi_mac::StaError;
#[cfg(target_arch = "xtensa")]
use esp32_cam_wifi_mac::StaState;
#[cfg(target_arch = "xtensa")]
use esp32_cam_wifi_mac::WifiDmaBuffers;
#[cfg(target_arch = "xtensa")]
use esp_hal::system::{Cpu, CpuControl, Stack};
#[cfg(target_arch = "xtensa")]
use klipper_cam_fw::http::{
    compact_request_buffer, handle_setup_http_request, parse_framed_http_request,
    select_preemption_victim, write_setup_scan_json, write_snapshot_headers_with_connection,
    FramedRequestState, KeepAliveConnState, KeepAliveContext as HttpKeepAliveContext,
    Port80KeepAlivePolicy as HttpKeepAlivePolicy, PostTxAction, ResponseConnection,
    SetupHttpOutcome, WifiScanEntry,
};
#[cfg(target_arch = "xtensa")]
use klipper_cam_fw::telemetry::{
    ccount, format_sha256_hex, paint_stack_sentinel, reset_reason_label, FwStats, StackHwmCache,
};
// DEVIATION R8-8: Xtensa-only runtime imports use target_arch conditional compilation while host and Xtensa targets both run Clippy -D warnings. Approved by user on 2026-12-14.
#[cfg(target_arch = "xtensa")]
use klipper_cam_fw::{
    write_http_error, AcquirePolicy, CoherentFenceCacheSync, FrameCacheSync, FramePoolError,
    IpMode, ParkMode, ProvStore, ProvisionedConfig, UartProvAction, UartProvSession,
    ZeroCopyFramePool, OTA_0_OFFSET, OTA_0_SIZE, OTA_1_OFFSET, OTA_1_SIZE,
};
// DEVIATION R8-8: Shared Xtensa/test imports avoid host non-test dead_code warnings while both host and Xtensa targets run Clippy -D warnings. Approved by user on 2026-12-14.
#[cfg(target_arch = "xtensa")]
use klipper_cam_fw::server::{
    can_coalesce_next_p81_frame, classify_net_burst_step, evaluate_dhcp_wait, evaluate_p80_closing,
    evaluate_p80_keep_alive_idle, evaluate_p81_owner_health, evaluate_wifi_disconnect,
    is_arp_announce_due, is_periodic_log_due, is_pwctrl_due, is_tx_backpressured,
    p80_sporadic_snapshot_is_yielding, plan_hdr_payload_step_with_inflight, plan_tcp_window_chunk,
    poll_fresh_snapshot_wait, select_fair_p80_p81_burst, select_p80_snapshot_pacing,
    should_close_p80_after_enqueue, should_execute_scheduled_reboot, should_flush_tx_burst,
    should_reap_p81_idle, should_send_next_stream_frame, should_yield_sporadic_p80_to_p81,
    superloop_tick_has_burst_budget, superloop_tick_is_fresh_for_housekeeping, BurstTurn,
    DhcpWaitAction, DhcpWaitCheck, FrameSource, KeepAliveContext, NetBurstSample, NetBurstStep,
    Port80CloseStep, Port80IdleDisposition, Port80WorkerState, Port81OwnerHealth,
    Port81OwnerSnapshot, Port81StreamProgress, Port81WorkerState, WifiDisconnectAction,
    WifiDisconnectCheck, ZeroCopyPoolPin, ZeroCopyPoolSource, ZeroCopySegment,
    ARP_FAST_INTERVAL_MS, ARP_STEADY_INTERVAL_MS, DHCP_WAIT_DIAG_INTERVAL_MS,
    DHCP_WAIT_WATCHDOG_MS, MAC_HW_STATS_INTERVAL_MS, OTA_REBOOT_FORCE_TIMEOUT_MS,
    P80_TX_IDLE_TIMEOUT_MS, P81_IDLE_REAP_TIMEOUT_MS, P81_PIPELINE_LOW_WATER_BYTES,
    PERIODIC_LOG_INTERVAL_MS, POLL_NET_BURST_MAX_ITERS, PORT80_SOCKET_COUNT, PORT81_SOCKET_COUNT,
    PWCTRL_MAX_INTERVAL_MS, PWCTRL_MIN_INTERVAL_MS, ROAM_HOME_GAP_MS, ROAM_MAX_CHANNEL,
    ROAM_SINGLE_CH_DWELL_MS, SYNTHETIC_STREAM_INTERVAL_MS, TCP_ENQUEUE_CHUNK_BYTES,
    TCP_MAX_INFLIGHT_BYTES, WIFI_DISCONNECT_WATCHDOG_MS, WIFI_RECONNECT_INTERVAL_MS,
    ZERO_COPY_ENQUEUE_MAX_STEPS,
};
#[cfg(any(target_arch = "xtensa", test))]
use klipper_cam_fw::server::{
    ota_headers_exceed_headroom, p80_ota_rx_expired, p80_tx_deadline_exceeded, P80IdleReapState,
    SingleCoreCaptureSchedule,
};
#[cfg(any(target_arch = "xtensa", test))]
use klipper_cam_fw::PSRAM_JPEG_POOL_SLOTS;
#[cfg(any(target_arch = "xtensa", test))]
use klipper_cam_fw::{
    CameraRole, ControlSyncState, FreshSnapshotWait, AP_IP, PSRAM_JPEG_SLOT_BYTES,
    REQUIRED_PSRAM_BYTES,
};

#[inline(never)]
fn hil_check_pins_and_xclk() -> bool {
    if WroverKitPins.validate_pins().is_err() {
        return false;
    }
    if WroverKitPins::XCLK != 21
        || WroverKitPins::SIOD != 26
        || WroverKitPins::SIOC != 27
        || WroverKitPins::VSYNC != 25
        || WroverKitPins::HREF != 23
        || WroverKitPins::PCLK != 22
    {
        return false;
    }

    let mut xclk = XclkController::new();
    let cfg = XclkConfig {
        pin_xclk: WroverKitPins::XCLK,
        ledc_timer: 0,
        ledc_channel: 0,
        xclk_freq_hz: DEFAULT_XCLK_FREQ_HZ,
    };
    if xclk.enable_out_clock(&cfg).is_err()
        || !xclk.is_enabled()
        || xclk.freq_hz() != DEFAULT_XCLK_FREQ_HZ
    {
        return false;
    }
    xclk.disable_out_clock();
    !xclk.is_enabled()
}

#[inline(never)]
fn hil_check_sccb_and_ov2640_hd() -> bool {
    let mut sccb_bus: MockSccbBus<512> = MockSccbBus::new();
    sccb_bus.preset_reg8(Ov2640::SLV_ADDR, esp32_cam_sensors::ov2640::REG_PID, 0x26);
    sccb_bus.preset_reg8(Ov2640::SLV_ADDR, esp32_cam_sensors::ov2640::REG_VER, 0x42);
    sccb_bus.preset_reg8(Ov2640::SLV_ADDR, esp32_cam_sensors::ov2640::REG_MIDH, 0x7F);
    sccb_bus.preset_reg8(Ov2640::SLV_ADDR, esp32_cam_sensors::ov2640::REG_MIDL, 0xA2);

    let sensor_id = match Ov2640::detect(&mut sccb_bus, Ov2640::SLV_ADDR) {
        Ok(id) => id,
        Err(_) => return false,
    };
    let mut ov2640 = Ov2640::from_id(Ov2640::SLV_ADDR, sensor_id);

    if ov2640.reset(&mut sccb_bus).is_err() {
        return false;
    }
    if ov2640
        .set_pixformat(&mut sccb_bus, PixelFormat::Jpeg)
        .is_err()
    {
        return false;
    }
    if ov2640.set_framesize(&mut sccb_bus, FrameSize::Hd).is_err() {
        return false;
    }
    if ov2640
        .set_quality(&mut sccb_bus, DEFAULT_JPEG_QUALITY as i32)
        .is_err()
    {
        return false;
    }

    let hsize8 = sccb_bus.reg8(Ov2640::SLV_ADDR, esp32_cam_sensors::ov2640::HSIZE8);
    let vsize8 = sccb_bus.reg8(Ov2640::SLV_ADDR, esp32_cam_sensors::ov2640::VSIZE8);
    let yoffl = sccb_bus.reg8(Ov2640::SLV_ADDR, esp32_cam_sensors::ov2640::YOFFL);

    hsize8 == 0xC8 && vsize8 == 0x96 && yoffl == 150
}

/// DMA ring for the I2S0 self-test: 4 nodes of 128 bytes. A `static`, so it
/// lies in internal SRAM (DMA-capable) and is 4-byte aligned (WP-08 step 7).
static SELF_TEST_RING: DmaRingStorage<4, 512> = DmaRingStorage::new();

#[inline(never)]
fn hil_check_ll_dma_and_i2s0() -> bool {
    let Some(mut i2s_cam) = Esp32I2sCamera::take() else {
        return false;
    };
    let ll_pins = WroverKitPins::PINS.to_ll_pin_config(true);
    if i2s_cam.set_pin(&ll_pins).is_err() || i2s_cam.gpio_bindings().len() != 12 {
        return false;
    }

    let mode = match i2s_cam.set_sample_mode(PixelFormat::Jpeg, DEFAULT_XCLK_FREQ_HZ, 0x26) {
        Ok(m) => m,
        Err(_) => return false,
    };

    let dma_sizing = match calc_dma_sizes(
        true,
        mode.sampling_mode,
        FrameSize::Hd.resolution().width,
        FrameSize::Hd.resolution().height,
        mode.in_bytes_per_pixel,
        DEFAULT_CAMERA_DMA_BUFFER_SIZE_MAX,
    ) {
        Ok(cfg) => cfg,
        Err(_) => return false,
    };
    if dma_sizing.dma_node_cnt == 0 || dma_sizing.dma_buffer_size == 0 {
        return false;
    }

    // WP-08 step 7: a checked, writable, aligned `'static` ring (it used to be
    // an immutable, 1-byte-aligned stack array) and a geometry that matches
    // it: 2 nodes per half-buffer.
    let Ok(mut ring) = SELF_TEST_RING.take_ring(128) else {
        return false;
    };
    match ring.parts_mut() {
        Ok((nodes, dma_buf)) if verify_circular_ring(nodes, dma_buf, 128).is_ok() => {}
        _ => return false,
    }
    let ring_cfg = esp32_cam_ll::DmaSizeConfig {
        dma_bytes_per_item: 4,
        dma_buffer_size: 512,
        dma_half_buffer_size: 256,
        dma_half_buffer_cnt: 2,
        dma_node_buffer_size: 128,
        dma_node_cnt: 4,
        lines_per_node: 1,
        nodes_per_line: 1,
        lines_per_half_buffer: 1,
        image_size: 512,
    };

    i2s_cam.vsync_intr_enable(true);
    if !i2s_cam.is_vsync_intr_enabled() {
        return false;
    }
    let started = match i2s_cam.start(&ring_cfg, &mut ring) {
        Ok(running) => {
            let ok = running.is_running();
            // Dropping the guard would stop the DMA too; stop explicitly.
            running.stop();
            ok
        }
        Err(_) => false,
    };
    let stopped = !i2s_cam.is_running() && ring.parts_mut().is_ok();
    let deinit_ok = i2s_cam.deinit().is_ok();
    started && stopped && deinit_ok
}

/// Private token for the in-memory HTTP/OTA self-test (never a device secret).
const HIL_SELF_TEST_OTA_TOKEN: &str = "hil-self-test-ota-token";

#[inline(never)]
fn hil_check_jpeg_pool_and_http_ota() -> bool {
    if !verify_partition_table_integrity() {
        return false;
    }

    let width = 16u16;
    let height = 8u16;
    let mut rgb888 = [0u8; 16 * 8 * 3];
    let mut i = 0;
    while i < 16 * 8 {
        rgb888[i * 3] = 40;
        rgb888[i * 3 + 1] = 120;
        rgb888[i * 3 + 2] = 200;
        i += 1;
    }
    let mut jpeg_encoded = [0u8; 640];
    let jpeg_len = match encode_rgb888_to_jpeg(&rgb888, &mut jpeg_encoded, width, height, 85) {
        Ok(len) => len,
        Err(_) => return false,
    };
    if verify_jpeg_soi(&jpeg_encoded[..jpeg_len]) != Some(0) {
        return false;
    }
    if verify_jpeg_eoi(&jpeg_encoded[..jpeg_len], false) != Some(jpeg_len - 2) {
        return false;
    }
    if parse_jpeg_dimensions(&jpeg_encoded[..jpeg_len]) != Some((width, height)) {
        return false;
    }

    let mut decoded_rgb = [0u8; 16 * 8 * 3];
    if decode_jpeg_to_rgb888(&jpeg_encoded[..jpeg_len], &mut decoded_rgb).is_err() {
        return false;
    }

    let el = DmaElement::new(jpeg_encoded[0], 0);
    if el.sample1() != jpeg_encoded[0] {
        return false;
    }

    // Verify RAII FramePool<2, 640> lease and drop return
    let mut pool: FramePool<2, 640> = FramePool::new(GrabMode::Latest);
    if pool
        .push_frame(
            &jpeg_encoded[..jpeg_len],
            width,
            height,
            PixelFormat::Jpeg,
            1000,
        )
        .is_err()
    {
        return false;
    }
    {
        let leased = match pool.take() {
            Ok(g) => g,
            Err(_) => return false,
        };
        if leased.as_slice() != &jpeg_encoded[..jpeg_len] || leased.width() != width {
            return false;
        }
    }
    if pool.free_count() != 2 {
        return false;
    }

    let mut pp_a = [0u8; 640];
    let mut pp_b = [0u8; 640];
    let mut pp = match PingPongFrameBuffer::new(&mut pp_a, &mut pp_b, &jpeg_encoded[..jpeg_len]) {
        Ok(p) => p,
        Err(_) => return false,
    };
    if pp
        .write_and_commit_inactive(&jpeg_encoded[..jpeg_len])
        .is_err()
        || pp.frame_seq() != 2
        || pp.active_slot_index() != 1
        || pp.active_frame() != &jpeg_encoded[..jpeg_len]
    {
        return false;
    }

    let fw_cam = CameraDriver::new(&jpeg_encoded[..jpeg_len], FrameSize::Hd);
    // The public default OTA token is refused with 403 (FW-NET-04), so the
    // in-memory OTA self-test uses its own private token.
    let mut self_test_cfg = KlipperCamConfig::WROVER_KIT_HD;
    self_test_cfg.ota_token = HIL_SELF_TEST_OTA_TOKEN;
    let mut runtime = FirmwareRuntime::new(self_test_cfg, fw_cam);
    runtime.on_wifi_sta_start();
    if runtime
        .on_wifi_got_ip(Ipv4Addr::new(172, 22, 1, 52))
        .is_err()
    {
        return false;
    }

    let mut resp_buf = [0u8; klipper_cam_fw::http::STATUS_JSON_BUF_LEN];
    let status_resp = match runtime.server.handle_raw_request(
        ServerPort::Control,
        b"GET /status HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
        &mut resp_buf,
    ) {
        Ok(bytes) => bytes,
        Err(_) => return false,
    };
    match HttpResponseView::parse(status_resp) {
        Ok(view) if view.status_code == 200 => {}
        _ => return false,
    }

    let snap_resp = match runtime.server.handle_raw_request(
        ServerPort::Control,
        b"GET /snapshot HTTP/1.1\r\nHost: 172.22.1.52\r\n\r\n",
        &mut resp_buf,
    ) {
        Ok(bytes) => bytes,
        Err(_) => return false,
    };
    match HttpResponseView::parse(snap_resp) {
        Ok(view) if view.status_code == 200 && view.body == &jpeg_encoded[..jpeg_len] => {}
        _ => return false,
    }

    let stream_resp = match runtime.server.handle_raw_request(
        ServerPort::Stream,
        b"GET /stream HTTP/1.1\r\nHost: 172.22.1.52:81\r\n\r\n",
        &mut resp_buf,
    ) {
        Ok(bytes) => bytes,
        Err(_) => return false,
    };
    match HttpResponseView::parse(stream_resp) {
        Ok(view) if view.status_code == 200 && view.content_type == Some(MJPEG_CONTENT_TYPE) => {}
        _ => return false,
    }

    let ota_payload = EspImageHeader::minimal_valid_image_64();
    let mut ota_req = [0u8; 256];
    let req_len = {
        let mut w = SliceWriter::new(&mut ota_req);
        let _ = w.write_str_checked("POST /update HTTP/1.1\r\nHost: 172.22.1.52\r\nX-OTA-Token: ");
        let _ = w.write_str_checked(HIL_SELF_TEST_OTA_TOKEN);
        let _ = w.write_str_checked("\r\nContent-Length: 96\r\n\r\n");
        let _ = w.write_bytes(&ota_payload);
        w.written_len()
    };
    let ota_resp = match runtime.server.handle_raw_request(
        ServerPort::Control,
        &ota_req[..req_len],
        &mut resp_buf,
    ) {
        Ok(bytes) => bytes,
        Err(_) => return false,
    };
    match HttpResponseView::parse(ota_resp) {
        Ok(view) if view.status_code == 200 => {}
        _ => return false,
    }

    runtime.server.is_reboot_scheduled()
        && runtime.server.last_ota_target_slot() == Some(OtaSlot::Ota1)
        && runtime.server.last_ota_bytes_written() == ota_payload.len()
}

pub fn run_firmware_self_test() -> bool {
    hil_check_pins_and_xclk()
        && hil_check_sccb_and_ov2640_hd()
        && hil_check_ll_dma_and_i2s0()
        && hil_check_jpeg_pool_and_http_ota()
}

#[cfg(not(target_arch = "xtensa"))]
fn main() {
    let ok = run_firmware_self_test();
    assert!(ok, "klipper-cam-fw self-test failed");
}

/// Nesting-safe, epoch-checked Core 1 pause/resume handshake state machine
/// (`M-019` / `C3-003`).
///
/// Uses an `AtomicU32` nesting depth and monotonic non-zero handshake epochs
/// (`req_epoch` / `ack_epoch`) plus a sticky fault latch on resume timeout to
/// prevent premature unpark on nested guards, ABA races, and sticky requests.
#[cfg_attr(not(target_arch = "xtensa"), allow(dead_code))]
struct Core1PauseState {
    depth: AtomicU32,
    req_epoch: AtomicU32,
    ack_epoch: AtomicU32,
    faulted: AtomicBool,
}

#[cfg_attr(not(target_arch = "xtensa"), allow(dead_code))]
impl Core1PauseState {
    const fn new() -> Self {
        Self {
            depth: AtomicU32::new(0),
            req_epoch: AtomicU32::new(0),
            ack_epoch: AtomicU32::new(0),
            faulted: AtomicBool::new(false),
        }
    }

    #[cfg_attr(target_arch = "xtensa", esp_hal::ram)]
    fn is_pause_requested(&self) -> bool {
        self.depth.load(Ordering::Acquire) > 0
    }

    #[cfg_attr(target_arch = "xtensa", esp_hal::ram)]
    fn req_epoch(&self) -> u32 {
        self.req_epoch.load(Ordering::Acquire)
    }

    #[cfg(test)]
    #[inline]
    fn ack_epoch(&self) -> u32 {
        self.ack_epoch.load(Ordering::Acquire)
    }

    #[cfg_attr(target_arch = "xtensa", esp_hal::ram)]
    fn is_acknowledged(&self) -> bool {
        self.ack_epoch.load(Ordering::Acquire) != 0
    }

    #[cfg(test)]
    #[inline]
    fn is_faulted(&self) -> bool {
        self.faulted.load(Ordering::Acquire)
    }

    #[cfg_attr(target_arch = "xtensa", esp_hal::ram)]
    fn ack_paused(&self, epoch: u32) {
        self.ack_epoch.store(epoch, Ordering::Release);
    }

    #[cfg_attr(target_arch = "xtensa", esp_hal::ram)]
    fn clear_ack(&self) {
        self.ack_epoch.store(0, Ordering::Release);
    }

    /// Acquires one pause nesting level. On the `0 -> 1` transition when
    /// `core1_active` is true, verifies `ack_epoch == 0` and bumps `req_epoch`
    /// BEFORE publishing `depth: 0 -> 1` (`Release`) so Core 1's `Acquire`
    /// load of `depth` always observes the new epoch (`M-019`). Rolls back
    /// `depth` on timeout so a failed pause never strands Core 1 deadlocked.
    #[cfg_attr(target_arch = "xtensa", esp_hal::ram)]
    fn begin_pause(&self, core1_active: bool, max_spins: u32, mut feed_wdt: impl FnMut()) -> bool {
        if self.faulted.load(Ordering::Acquire) {
            return false;
        }
        loop {
            let cur = self.depth.load(Ordering::Acquire);
            if cur == u32::MAX {
                return false;
            }
            if !core1_active {
                if self
                    .depth
                    .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return true;
                }
                continue;
            }

            if cur > 0 {
                let req = self.req_epoch.load(Ordering::Acquire);
                let ack = self.ack_epoch.load(Ordering::Acquire);
                if req == 0 || ack != req {
                    return false;
                }
                if self
                    .depth
                    .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return true;
                }
                continue;
            }

            // Outermost 0 -> 1 transition: verify no stale ACK remains from an
            // earlier cycle and bump `req_epoch` BEFORE publishing `depth = 1`
            // so Core 1 can never observe `depth > 0` with a stale epoch.
            if self.ack_epoch.load(Ordering::Acquire) != 0 {
                self.faulted.store(true, Ordering::Release);
                return false;
            }

            let mut next_epoch = self
                .req_epoch
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1);
            if next_epoch == 0 {
                next_epoch = self
                    .req_epoch
                    .fetch_add(1, Ordering::AcqRel)
                    .wrapping_add(1);
            }

            if self
                .depth
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return false;
            }

            for spin in 0..max_spins {
                if self.ack_epoch.load(Ordering::Acquire) == next_epoch {
                    return true;
                }
                if (spin & 0xFFF) == 0 {
                    feed_wdt();
                }
                core::hint::spin_loop();
            }

            // Pause timed out: roll back depth so Core 1 is never left stranded.
            self.depth.fetch_sub(1, Ordering::AcqRel);
            return false;
        }
    }

    /// Releases one pause nesting level. Only when depth drops `1 -> 0` does
    /// Core 1 unpark; waits up to `max_spins` for `ack_epoch == 0` and latches
    /// `faulted = true` on timeout so subsequent flash ops are refused.
    #[cfg_attr(target_arch = "xtensa", esp_hal::ram)]
    fn end_pause(&self, core1_active: bool, max_spins: u32, mut feed_wdt: impl FnMut()) -> bool {
        let prev_depth = loop {
            let cur = self.depth.load(Ordering::Acquire);
            if cur == 0 {
                // Already unpaused (e.g. cleanup resume after timeout rollback).
                return true;
            }
            if self
                .depth
                .compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break cur;
            }
        };

        if prev_depth > 1 || !core1_active {
            return true;
        }

        for spin in 0..max_spins {
            if self.ack_epoch.load(Ordering::Acquire) == 0 {
                return true;
            }
            if (spin & 0xFFF) == 0 {
                feed_wdt();
            }
            core::hint::spin_loop();
        }

        self.faulted.store(true, Ordering::Release);
        false
    }
}

/// Maps ESP32 DROM/IROM MMU flash page indices to an [`OtaSlot`] using the
/// shared partition constants (`M-224` / `C3-063`).
#[cfg_attr(not(target_arch = "xtensa"), allow(dead_code))]
#[inline]
const fn decode_ota_slot_from_mmu_entries(drom_entry: u32, irom_entry: u32) -> Option<OtaSlot> {
    const OTA0_PAGE_START: u32 = klipper_cam_fw::OTA_0_OFFSET >> 16;
    const OTA0_PAGE_END: u32 = (klipper_cam_fw::OTA_0_OFFSET + klipper_cam_fw::OTA_0_SIZE) >> 16;
    const OTA1_PAGE_START: u32 = klipper_cam_fw::OTA_1_OFFSET >> 16;
    const OTA1_PAGE_END: u32 = (klipper_cam_fw::OTA_1_OFFSET + klipper_cam_fw::OTA_1_SIZE) >> 16;

    const fn classify(entry: u32) -> Option<OtaSlot> {
        if (entry & 0x100) != 0 {
            return None;
        }
        let page = entry & 0xFF;
        if page >= OTA1_PAGE_START && page < OTA1_PAGE_END {
            Some(OtaSlot::Ota1)
        } else if page >= OTA0_PAGE_START && page < OTA0_PAGE_END {
            Some(OtaSlot::Ota0)
        } else {
            None
        }
    }

    match (classify(drom_entry), classify(irom_entry)) {
        (Some(OtaSlot::Ota1), _) | (_, Some(OtaSlot::Ota1)) => Some(OtaSlot::Ota1),
        (Some(OtaSlot::Ota0), _) | (_, Some(OtaSlot::Ota0)) => Some(OtaSlot::Ota0),
        (None, None) => None,
    }
}

/// Idle fallback timeout in SoftAP Setup Mode when saved STA credentials exist
/// (`180_000 ms` = 3 minutes) so the board reboots and retries STA after a
/// power outage once the router recovers.
#[cfg_attr(not(target_arch = "xtensa"), allow(dead_code))]
const AP_FALLBACK_IDLE_RETRY_MS: u64 = 180_000;

/// Returns `true` when firmware should enter SoftAP Setup Mode immediately on
/// boot (before attempting STA association or starting the Core 1 camera).
#[cfg_attr(not(target_arch = "xtensa"), allow(dead_code))]
#[inline]
const fn should_enter_setup_on_boot(provisioning_ap: bool, has_sta_creds: bool) -> bool {
    provisioning_ap && !has_sta_creds
}

/// Returns `true` when SoftAP Setup Mode (entered as a STA fallback while
/// valid saved credentials exist) has been idle with zero associated clients
/// for at least [`AP_FALLBACK_IDLE_RETRY_MS`] (`180_000 ms`) and should reboot
/// to retry STA.
#[cfg_attr(not(target_arch = "xtensa"), allow(dead_code))]
#[inline]
const fn should_retry_sta_after_ap_idle(
    had_saved_creds: bool,
    associated_clients: usize,
    now_ms: u64,
    last_activity_ms: u64,
) -> bool {
    had_saved_creds
        && associated_clients == 0
        && now_ms.saturating_sub(last_activity_ms) >= AP_FALLBACK_IDLE_RETRY_MS
}

/// Outcome of inspecting an incoming Ethernet-II frame in SoftAP Setup Mode for
/// UDP DHCPv4 (port 67) or captive-portal DNS (port 53).
#[cfg_attr(not(target_arch = "xtensa"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SetupL2UdpAction {
    /// Not a Setup Mode UDP DHCP/DNS packet; forward unchanged to `smoltcp`.
    PassToStack,
    /// Matched Setup Mode UDP port 67/53 but malformed or ignored; drop without
    /// forwarding to `smoltcp`.
    Drop,
    /// Constructed a complete Ethernet-II + IPv4 + UDP reply frame of `usize`
    /// bytes in `eth_tx_out`.
    Reply(usize),
}

/// Accumulates big-endian 16-bit words into a 32-bit one's-complement sum.
#[cfg_attr(not(target_arch = "xtensa"), allow(dead_code))]
#[inline]
fn internet_checksum_add_slice(mut sum: u32, data: &[u8]) -> u32 {
    let mut i = 0usize;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], 0]));
    }
    sum
}

/// Folds a 32-bit one's-complement sum into a 16-bit RFC 791/768 checksum.
#[cfg_attr(not(target_arch = "xtensa"), allow(dead_code))]
#[inline]
const fn internet_checksum_fold(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Writes an Ethernet-II (14 B) + IPv4 (20 B) + UDP (8 B) header prefix into
/// `eth_tx_out[..42]` around a UDP payload already written at
/// `eth_tx_out[42..42 + payload_len]`.
#[cfg_attr(not(target_arch = "xtensa"), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
fn finalize_udp_eth_reply(
    eth_tx_out: &mut [u8],
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload_len: usize,
    ip_id: u16,
) -> Option<usize> {
    const HDR_LEN: usize = 14 + 20 + 8;
    let total_frame_len = HDR_LEN.checked_add(payload_len)?;
    let ipv4_total_len = u16::try_from(20usize.checked_add(8)?.checked_add(payload_len)?).ok()?;
    let udp_len = u16::try_from(8usize.checked_add(payload_len)?).ok()?;
    if total_frame_len > eth_tx_out.len() {
        return None;
    }

    // Ethernet II header (14 B)
    eth_tx_out[0..6].copy_from_slice(&dst_mac);
    eth_tx_out[6..12].copy_from_slice(&src_mac);
    eth_tx_out[12] = 0x08;
    eth_tx_out[13] = 0x00;

    // IPv4 header (20 B)
    let ip = &mut eth_tx_out[14..34];
    ip[0] = 0x45; // Version=4, IHL=5
    ip[1] = 0x00; // DSCP/ECN
    ip[2..4].copy_from_slice(&ipv4_total_len.to_be_bytes());
    ip[4..6].copy_from_slice(&ip_id.to_be_bytes());
    ip[6..8].copy_from_slice(&[0x00, 0x00]); // Flags/FragOffset
    ip[8] = 64; // TTL
    ip[9] = 17; // Protocol = UDP
    ip[10..12].copy_from_slice(&[0x00, 0x00]); // Checksum placeholder
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let ip_csum = internet_checksum_fold(internet_checksum_add_slice(0, ip));
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // UDP header (8 B)
    eth_tx_out[34..36].copy_from_slice(&src_port.to_be_bytes());
    eth_tx_out[36..38].copy_from_slice(&dst_port.to_be_bytes());
    eth_tx_out[38..40].copy_from_slice(&udp_len.to_be_bytes());
    eth_tx_out[40..42].copy_from_slice(&[0x00, 0x00]);

    // RFC 768 UDP checksum (pseudo-header + UDP header + payload)
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src_ip);
    pseudo[4..8].copy_from_slice(&dst_ip);
    pseudo[8] = 0;
    pseudo[9] = 17;
    pseudo[10..12].copy_from_slice(&udp_len.to_be_bytes());
    let mut udp_sum = internet_checksum_add_slice(0, &pseudo);
    udp_sum = internet_checksum_add_slice(udp_sum, &eth_tx_out[34..total_frame_len]);
    let raw_udp_csum = internet_checksum_fold(udp_sum);
    let udp_csum = if raw_udp_csum == 0 {
        0xFFFF
    } else {
        raw_udp_csum
    };
    eth_tx_out[40..42].copy_from_slice(&udp_csum.to_be_bytes());

    Some(total_frame_len)
}

/// Intercepts SoftAP Setup Mode UDP DHCPv4 (port 67) and captive-portal DNS
/// (port 53) frames at Layer 2 so `smoltcp` needs no extra `socket-udp`
/// feature and broadcast `0.0.0.0 -> 255.255.255.255` DHCP replies work
/// reliably without ARP state.
#[cfg_attr(not(target_arch = "xtensa"), allow(dead_code))]
fn process_setup_l2_udp_frame(
    eth_rx: &[u8],
    ap_mac: [u8; 6],
    ap_ip: [u8; 4],
    dhcp: &mut DhcpServer,
    ip_id: u16,
    eth_tx_out: &mut [u8],
) -> SetupL2UdpAction {
    const L2_UDP_HDR_LEN: usize = 14 + 20 + 8;
    if eth_rx.len() < L2_UDP_HDR_LEN || eth_tx_out.len() < L2_UDP_HDR_LEN {
        return SetupL2UdpAction::PassToStack;
    }
    if eth_rx[12] != 0x08 || eth_rx[13] != 0x00 {
        return SetupL2UdpAction::PassToStack;
    }

    let client_mac = [
        eth_rx[6], eth_rx[7], eth_rx[8], eth_rx[9], eth_rx[10], eth_rx[11],
    ];
    let ip = &eth_rx[14..];
    let ver = ip[0] >> 4;
    let ihl = usize::from(ip[0] & 0x0F) * 4;
    if ver != 4 || ihl < 20 || ip.len() < ihl + 8 {
        return SetupL2UdpAction::PassToStack;
    }
    let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if total_len < ihl + 8 || total_len > ip.len() {
        return SetupL2UdpAction::PassToStack;
    }
    let flags_frag = u16::from_be_bytes([ip[6], ip[7]]);
    if (flags_frag & 0x3FFF) != 0 || ip[9] != 17 {
        return SetupL2UdpAction::PassToStack;
    }

    let src_ip = [ip[12], ip[13], ip[14], ip[15]];
    let dst_ip = [ip[16], ip[17], ip[18], ip[19]];
    let udp = &ip[ihl..total_len];
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len < 8 || udp_len > udp.len() {
        return SetupL2UdpAction::PassToStack;
    }
    let udp_payload = &udp[8..udp_len];

    if dst_port == DHCP_SERVER_PORT {
        if dst_ip != ap_ip && dst_ip != [255, 255, 255, 255] {
            return SetupL2UdpAction::PassToStack;
        }
        let Some(resp_len) = dhcp.handle_packet(udp_payload, &mut eth_tx_out[L2_UDP_HDR_LEN..])
        else {
            return SetupL2UdpAction::Drop;
        };
        let req_bcast = udp_payload.len() >= 12 && (udp_payload[10] & 0x80) != 0;
        let resp_bcast = resp_len >= 12 && (eth_tx_out[L2_UDP_HDR_LEN + 10] & 0x80) != 0;
        let (reply_dst_mac, reply_dst_ip) = if src_ip == [0, 0, 0, 0] || req_bcast || resp_bcast {
            ([0xFF; 6], [255, 255, 255, 255])
        } else {
            (client_mac, src_ip)
        };
        match finalize_udp_eth_reply(
            eth_tx_out,
            reply_dst_mac,
            ap_mac,
            ap_ip,
            reply_dst_ip,
            DHCP_SERVER_PORT,
            DHCP_CLIENT_PORT,
            resp_len,
            ip_id,
        ) {
            Some(frame_len) => SetupL2UdpAction::Reply(frame_len),
            None => SetupL2UdpAction::Drop,
        }
    } else if dst_port == DNS_PORT {
        if dst_ip != ap_ip && dst_ip != [255, 255, 255, 255] {
            return SetupL2UdpAction::PassToStack;
        }
        if src_ip == [0, 0, 0, 0] || src_port == 0 {
            return SetupL2UdpAction::Drop;
        }
        let Some(resp_len) =
            handle_captive_dns_query(udp_payload, ap_ip, &mut eth_tx_out[L2_UDP_HDR_LEN..])
        else {
            return SetupL2UdpAction::Drop;
        };
        match finalize_udp_eth_reply(
            eth_tx_out, client_mac, ap_mac, ap_ip, src_ip, DNS_PORT, src_port, resp_len, ip_id,
        ) {
            Some(frame_len) => SetupL2UdpAction::Reply(frame_len),
            None => SetupL2UdpAction::Drop,
        }
    } else {
        SetupL2UdpAction::PassToStack
    }
}

#[cfg(target_arch = "xtensa")]
#[repr(C, align(4))]
struct AlignedDmaBuf([u8; 32768]);

#[cfg(target_arch = "xtensa")]
struct I2sDmaBuffers {
    desc: [Lldesc; 16],
    buf: AlignedDmaBuf,
}

/// Atomic lease-guarded static storage for I2S0 DMA descriptors and buffer
/// (`M-077`, `M-080`).
#[cfg(target_arch = "xtensa")]
struct I2sDmaSlot {
    borrowed: AtomicBool,
    inner: UnsafeCell<I2sDmaBuffers>,
}

// JUSTIFICATION: Synchronize static I2S0 DMA descriptor ring across cores via
// an atomic single-owner lease guard.
// SAFETY:
// 1. Preconditions: Only one core may hold an `I2sDmaLease` at a time.
// 2. Alignment & Layout: `I2sDmaBuffers` is 4-byte aligned in internal DRAM.
// 3. Provenance & Lifetime: Static `.bss` storage lives for `'static`.
// 4. Aliasing: `borrowed` CAS guarantees unique `&mut` access per lease.
// 5. Synchronization: `AcqRel` CAS on acquire paired with `Release` on drop.
// 6. Panic Safety: Bare-metal firmware uses `panic = "abort"`.
#[cfg(target_arch = "xtensa")]
unsafe impl Sync for I2sDmaSlot {}

#[cfg(target_arch = "xtensa")]
struct I2sDmaLease<'a> {
    slot: &'a I2sDmaSlot,
}

#[cfg(target_arch = "xtensa")]
impl I2sDmaSlot {
    const fn new() -> Self {
        Self {
            borrowed: AtomicBool::new(false),
            inner: UnsafeCell::new(I2sDmaBuffers {
                desc: [Lldesc::EMPTY; 16],
                buf: AlignedDmaBuf([0u8; 32768]),
            }),
        }
    }

    #[esp_hal::ram]
    fn try_borrow(&self) -> Option<I2sDmaLease<'_>> {
        if self
            .borrowed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            Some(I2sDmaLease { slot: self })
        } else {
            None
        }
    }
}

#[cfg(target_arch = "xtensa")]
impl I2sDmaLease<'_> {
    #[esp_hal::ram]
    fn parts_mut(&mut self) -> (&mut [Lldesc; 16], &mut [u8; 32768]) {
        // JUSTIFICATION: Provide unique mutable slices to leased DMA storage.
        // SAFETY:
        // 1. Preconditions: `I2sDmaLease` holds the atomic `borrowed` flag.
        // 2. Alignment: `desc` and `buf` are 4-byte aligned in internal DRAM.
        // 3. Provenance: `self.slot.inner` lives in static `.bss`.
        // 4. Aliasing: `&mut self` prevents overlapping borrows of this lease.
        // 5. Synchronization: Acquire CAS in `try_borrow`, Release in `Drop`.
        // 6. Panic Safety: Pure field projection cannot panic.
        let inner = unsafe { &mut *self.slot.inner.get() };
        (&mut inner.desc, &mut inner.buf.0)
    }
}

#[cfg(target_arch = "xtensa")]
impl Drop for I2sDmaLease<'_> {
    #[esp_hal::ram]
    fn drop(&mut self) {
        self.slot.borrowed.store(false, Ordering::Release);
    }
}

/// Single-shot Core 0 static cell eliminating unsynchronized `static mut`
/// globals (`M-080` / `C3-014`).
#[cfg(target_arch = "xtensa")]
struct Core0TakeCell<T> {
    taken: AtomicBool,
    value: UnsafeCell<T>,
}

// JUSTIFICATION: Static Core 0 singleton cell synchronized by atomic CAS.
// SAFETY:
// 1. Preconditions: `take()` enforces `Cpu::current() == Cpu::ProCpu`.
// 2. Alignment & Layout: Inline `UnsafeCell<T>` preserves alignment of `T`.
// 3. Provenance & Lifetime: Static `.bss` storage lives for `'static`.
// 4. Aliasing: Single-shot CAS grants at most one `&'static mut T`.
// 5. Synchronization: `AcqRel` CAS guarantees exclusive handoff.
// 6. Panic Safety: Bare-metal firmware uses `panic = "abort"`.
#[cfg(target_arch = "xtensa")]
unsafe impl<T: Send> Sync for Core0TakeCell<T> {}

#[cfg(target_arch = "xtensa")]
impl<T> Core0TakeCell<T> {
    const fn new(val: T) -> Self {
        Self {
            taken: AtomicBool::new(false),
            value: UnsafeCell::new(val),
        }
    }

    #[allow(clippy::mut_from_ref)]
    fn take(&'static self) -> Option<&'static mut T> {
        if Cpu::current() != Cpu::ProCpu {
            return None;
        }
        if self
            .taken
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }
        // JUSTIFICATION: Claim sole mutable reference after atomic CAS.
        // SAFETY:
        // 1. Preconditions: Running on Core 0 and `taken` transitioned 0 -> 1.
        // 2. Alignment: `self.value` is validly aligned for `T`.
        // 3. Provenance: `&'static self` backs `'static` storage.
        // 4. Aliasing: No other reference can ever be handed out.
        // 5. Synchronization: `AcqRel` CAS orders prior initialization.
        // 6. Panic Safety: No panic occurs between CAS and return.
        Some(unsafe { &mut *self.value.get() })
    }

    fn raw_ptr(&self) -> *const T {
        self.value.get().cast_const()
    }
}

/// Single-shot Core 1 static cell eliminating unsynchronized `static mut`
/// globals and keeping large Core 1 working buffers off the 8 KiB stack.
#[cfg(target_arch = "xtensa")]
struct Core1TakeCell<T> {
    taken: AtomicBool,
    value: UnsafeCell<T>,
}

// JUSTIFICATION: Static Core 1 singleton cell synchronized by atomic CAS.
// SAFETY:
// 1. Preconditions: `take()` enforces `Cpu::current() == Cpu::AppCpu`.
// 2. Alignment & Layout: Inline `UnsafeCell<T>` preserves alignment of `T`.
// 3. Provenance & Lifetime: Static `.bss` storage lives for `'static`.
// 4. Aliasing: Single-shot CAS grants at most one `&'static mut T`.
// 5. Synchronization: `AcqRel` CAS guarantees exclusive handoff.
// 6. Panic Safety: Bare-metal firmware uses `panic = "abort"`.
#[cfg(target_arch = "xtensa")]
unsafe impl<T: Send> Sync for Core1TakeCell<T> {}

#[cfg(target_arch = "xtensa")]
impl<T> Core1TakeCell<T> {
    const fn new(val: T) -> Self {
        Self {
            taken: AtomicBool::new(false),
            value: UnsafeCell::new(val),
        }
    }

    fn take_ptr(&'static self) -> Option<core::ptr::NonNull<T>> {
        if Cpu::current() != Cpu::AppCpu {
            return None;
        }
        if self
            .taken
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }
        core::ptr::NonNull::new(self.value.get())
    }
}

/// Atomic state-guarded `Option<T>` singleton supporting boot-time `put`,
/// exclusive Core 0 `with_mut`, and single-shot cross-core ownership `take`
/// (`M-080` / `C3-014`).
#[cfg(target_arch = "xtensa")]
struct OnceOptionSlot<T> {
    // 0 = Empty, 1 = Locked/Busy, 2 = Ready
    state: AtomicU8,
    slot: UnsafeCell<Option<T>>,
}

// JUSTIFICATION: Synchronized singleton slot for owned cross-core handoff.
// SAFETY:
// 1. Preconditions: Every access transitions `state` via `AcqRel` CAS.
// 2. Alignment & Layout: `UnsafeCell<Option<T>>` preserves `Option<T>` layout.
// 3. Provenance & Lifetime: Static `.bss` storage lives for `'static`.
// 4. Aliasing: Only the holder of `state == 1` accesses `self.slot`.
// 5. Synchronization: `AcqRel` CAS + `Release` store orders `T` transfer.
// 6. Panic Safety: Bare-metal firmware uses `panic = "abort"`.
#[cfg(target_arch = "xtensa")]
unsafe impl<T: Send> Sync for OnceOptionSlot<T> {}

#[cfg(target_arch = "xtensa")]
impl<T: Send> OnceOptionSlot<T> {
    const fn new() -> Self {
        Self {
            state: AtomicU8::new(0),
            slot: UnsafeCell::new(None),
        }
    }

    fn put(&self, val: T) -> bool {
        if self
            .state
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        // JUSTIFICATION: Store initial value while holding exclusive state=1.
        // SAFETY: CAS transitioned state 0 -> 1; no concurrent access exists.
        unsafe {
            *self.slot.get() = Some(val);
        }
        self.state.store(2, Ordering::Release);
        true
    }

    fn with_mut<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        if self
            .state
            .compare_exchange(2, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }
        // JUSTIFICATION: Borrow stored value exclusively while state == 1.
        // SAFETY: CAS transitioned state 2 -> 1; restored to 2 before return.
        let res = unsafe { (*self.slot.get()).as_mut().map(f) };
        self.state.store(2, Ordering::Release);
        res
    }

    #[esp_hal::ram]
    fn take(&self) -> Option<T> {
        if self
            .state
            .compare_exchange(2, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }
        // JUSTIFICATION: Move owned value out while holding exclusive state=1.
        // SAFETY: CAS transitioned state 2 -> 1; slot becomes Empty (state=0).
        let val = unsafe { (*self.slot.get()).take() };
        self.state.store(0, Ordering::Release);
        val
    }
}

#[cfg(target_arch = "xtensa")]
static I2S_DMA_STORAGE: I2sDmaSlot = I2sDmaSlot::new();

#[cfg(target_arch = "xtensa")]
static APP_CORE_STACK: Core0TakeCell<Stack<8192>> = Core0TakeCell::new(Stack::new());

#[cfg(target_arch = "xtensa")]
static FW_STATS: FwStats = FwStats::new();

#[cfg(target_arch = "xtensa")]
static OTA_FLASH_ERRORS: AtomicU32 = AtomicU32::new(0);

#[cfg(target_arch = "xtensa")]
static CORE1_SYNC_TIMEOUTS: AtomicU32 = AtomicU32::new(0);

#[cfg(target_arch = "xtensa")]
static VSYNC_TIMEOUTS: AtomicU32 = AtomicU32::new(0);

#[cfg(target_arch = "xtensa")]
static NET_POLL_ERRORS: AtomicU32 = AtomicU32::new(0);

/// Hardware `PsramVaddrMode::LowHigh` 2 MiB split offset between `PRO_CPU`
/// `POOL0` (`[0x3F80_0000, 0x3FA0_0000)`) and `APP_CPU` `POOL1`
/// (`[0x3FA0_0000, 0x3FC0_0000)`).
#[cfg(any(target_arch = "xtensa", test))]
const PSRAM_LOW_HIGH_SPLIT_BYTES: usize = 2 * 1024 * 1024;

/// Total carved Port 80 (`648 KiB`) and Port 81 (`396 KiB`) TCP/HTTP PSRAM
/// buffers placed strictly inside Low 2 MiB (`POOL0`).
#[cfg(any(target_arch = "xtensa", test))]
const PSRAM_CARVED_TCP_BUFFERS_BYTES: usize = (6 * (24 + 64 + 4 + 16) + 3 * (4 + 128)) * 1024;

/// Single-constant PSRAM virtual-address mapping selector for Phase 3 A/B
/// bisection (`PsramVaddrMode::LowHigh` vs. `Evenodd` vs. `Normal`).
///
/// `LowHigh` routes Low 2 MiB (`0x3F80_0000..0x3FA0_0000`) exclusively through
/// `PRO_CPU` `POOL0` (`wifi_driver` + TCP buffers) and High 2 MiB
/// (`0x3FA0_0000..0x3FC0_0000`) exclusively through `APP_CPU` `POOL1`
/// (`FRAME_POOL`), keeping both cores hardware-coherent with zero JPEG cache
/// eviction of `PRO_CPU` `POOL0`.
#[cfg(target_arch = "xtensa")]
const FW_PSRAM_VADDR_MODE: esp_hal::psram::PsramVaddrMode = esp_hal::psram::PsramVaddrMode::LowHigh;

#[cfg(target_arch = "xtensa")]
#[inline]
const fn psram_mode_uses_shared_app_cache(mode: esp_hal::psram::PsramVaddrMode) -> bool {
    matches!(
        mode,
        esp_hal::psram::PsramVaddrMode::LowHigh | esp_hal::psram::PsramVaddrMode::Evenodd
    )
}

/// Bounded Port 80 HTTP/1.1 Keep-Alive policy (`64` requests, `5,000 ms` idle
/// timeout, `4`-socket saturation preemption).
#[cfg(target_arch = "xtensa")]
const P80_KEEP_ALIVE_POLICY: HttpKeepAlivePolicy = HttpKeepAlivePolicy::DEFAULT;

/// Mapped external PSRAM base address recorded once from `Psram::raw_parts()`.
#[cfg(target_arch = "xtensa")]
static PSRAM_MAPPED_BASE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Mapped external PSRAM length recorded once from `Psram::raw_parts()`.
#[cfg(target_arch = "xtensa")]
static PSRAM_MAPPED_LEN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Waits for `APP_CACHE` to reach `IDLE` (`app_cache_state == 1`) when active,
/// then clears `app_cache_enable` and reads back `app_cache_ctrl`.
///
/// Matches ESP-IDF `cache_ll_l1_disable_cache()` so in-flight fills or dirty
/// writebacks finish before `APP_CACHE` turns off ahead of `flush_cache`.
#[cfg(target_arch = "xtensa")]
#[esp_hal::ram]
fn disable_app_cache_for_shared_start_core1() {
    if !psram_mode_uses_shared_app_cache(FW_PSRAM_VADDR_MODE) {
        return;
    }
    let dport = esp_hal::peripherals::DPORT::regs();
    if dport
        .app_cache_ctrl()
        .read()
        .app_cache_enable()
        .bit_is_set()
    {
        let mut spin = 0u32;
        while dport.app_dcache_dbug0().read().app_cache_state().bits() != 1 && spin < 100_000 {
            spin = spin.wrapping_add(1);
        }
        dport
            .app_cache_ctrl()
            .modify(|_, w| w.app_cache_enable().clear_bit());
        let _ = dport.app_cache_ctrl().read();
    }
}

/// Flushes and enables `APP_CACHE` (`POOL1`: High 2 MiB in `LowHigh` or odd
/// 32-byte lines in `Evenodd`) after `Psram::new()`.
///
/// `esp-hal 1.3.0` sets `app_dram_hl` / `app_dram_split` and unmasks
/// `APP_CACHE` DRAM1 ranges in `psram/esp32.rs` without flushing or setting
/// `app_cache_enable` until `start_core1()`. Without this step, Core 0 loads
/// from `POOL1` PSRAM addresses read `0xbad00bad`.
#[cfg(target_arch = "xtensa")]
#[esp_hal::ram]
fn enable_app_cache_for_shared_psram() {
    if !psram_mode_uses_shared_app_cache(FW_PSRAM_VADDR_MODE) {
        return;
    }
    disable_app_cache_for_shared_start_core1();
    let dport = esp_hal::peripherals::DPORT::regs();
    let spi0 = esp_hal::peripherals::SPI0::regs();
    dport
        .app_cache_ctrl()
        .modify(|_, w| w.app_cache_flush_ena().clear_bit());
    dport
        .app_cache_ctrl()
        .modify(|_, w| w.app_cache_flush_ena().set_bit());
    let mut spin = 0u32;
    while dport
        .app_cache_ctrl()
        .read()
        .app_cache_flush_done()
        .bit_is_clear()
        && spin < 100_000
    {
        spin = spin.wrapping_add(1);
    }
    dport
        .app_cache_ctrl()
        .modify(|_, w| w.app_cache_flush_ena().clear_bit());
    spi0.cache_fctrl().modify(|_, w| w.cache_req_en().set_bit());
    dport
        .app_cache_ctrl()
        .modify(|_, w| w.app_cache_enable().set_bit());
    let _ = dport.app_cache_ctrl().read();
}

/// Evicts all dirty 32-byte PSRAM lines from both `POOL0` (32 KiB 2-way) and
/// `POOL1` (32 KiB 2-way) back to external PSRAM before SPI NOR Flash cache
/// disable or `start_app_core()`.
///
/// In `LowHigh`, sweeps `64 KiB` stride-32 in Low 2 MiB (`POOL0`) AND `64 KiB`
/// stride-32 in High 2 MiB (`POOL1`), matching `esp-hal 1.3.0`
/// `psram::esp32::writeback_cache()`. In `Evenodd`/`Normal`, sweeps `128 KiB`
/// stride-32 from `base`.
#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".text.boot_cold")]
fn writeback_esp32_psram_cache() {
    const CACHE_LINE_BYTES: usize = klipper_cam_fw::DEFAULT_CACHE_LINE_BYTES;
    const LOW_HIGH_SPAN_BYTES: usize = 64 * 1024;
    const LOW_HIGH_LINES: usize = LOW_HIGH_SPAN_BYTES / CACHE_LINE_BYTES;
    const EVENODD_SPAN_BYTES: usize = 128 * 1024;
    const EVENODD_LINES: usize = EVENODD_SPAN_BYTES / CACHE_LINE_BYTES;

    let base = PSRAM_MAPPED_BASE.load(Ordering::Acquire);
    let len = PSRAM_MAPPED_LEN.load(Ordering::Acquire);
    if base == 0 {
        return;
    }
    let psram = base as *const u8;
    if matches!(FW_PSRAM_VADDR_MODE, esp_hal::psram::PsramVaddrMode::LowHigh) {
        if len < PSRAM_LOW_HIGH_SPLIT_BYTES + LOW_HIGH_SPAN_BYTES {
            return;
        }
        for line_idx in 0..LOW_HIGH_LINES {
            let offset = line_idx * CACHE_LINE_BYTES;
            // JUSTIFICATION: Classic ESP32 lacks per-address PSRAM writeback
            // ROM ops; `esp-hal`'s `psram::esp32::writeback_cache()` performs
            // this exact dual-half stride-32 volatile read sweep.
            // SAFETY:
            // 1. Preconditions: `base` and `len >= 2 MiB + 64 KiB` recorded
            //    from `Psram::raw_parts()` after Low+High R/W verification.
            // 2. Alignment & Layout: `u8` has alignment 1; both offsets `< len`.
            // 3. Provenance & Lifetime: Mapped external PSRAM lives for `'static`.
            // 4. Aliasing: Core 1 is parked or unstarted; read-only volatile
            //    loads never mutate PSRAM contents or form Rust references.
            // 5. Synchronization: Bracketed by `SeqCst` fences.
            // 6. Panic Safety: Statically bounded `0..2048` loop cannot panic.
            unsafe {
                let _ = core::ptr::read_volatile(psram.wrapping_add(offset));
                let _ = core::ptr::read_volatile(
                    psram.wrapping_add(PSRAM_LOW_HIGH_SPLIT_BYTES + offset),
                );
            }
        }
    } else {
        if len < EVENODD_SPAN_BYTES {
            return;
        }
        for line_idx in 0..EVENODD_LINES {
            let offset = line_idx * CACHE_LINE_BYTES;
            // JUSTIFICATION: Stride-32 volatile PSRAM sweep over 128 KiB evicts
            // both ways of every set in both `POOL0` and `POOL1` under `Evenodd`.
            // SAFETY:
            // 1. Preconditions: `base` and `len >= 128 KiB` recorded from
            //    `Psram::raw_parts()` after PSRAM verification; caches enabled.
            // 2. Alignment & Layout: `u8` has alignment 1; `offset < 128 KiB <= len`.
            // 3. Provenance & Lifetime: Mapped external PSRAM lives for `'static`.
            // 4. Aliasing: Core 1 is parked or unstarted; read-only volatile
            //    loads never mutate PSRAM contents or form Rust references.
            // 5. Synchronization: Bracketed by `SeqCst` fences.
            // 6. Panic Safety: Statically bounded `0..4096` loop cannot panic.
            unsafe {
                let _ = core::ptr::read_volatile(psram.wrapping_add(offset));
            }
        }
    }
}

/// Hardware-coherent ESP32 shared-cache (`LowHigh` / `Evenodd`) sync adapter
/// for [`ZeroCopyFramePool`].
///
/// Delegates cross-core `Acquire`/`Release` fences to
/// [`CoherentFenceCacheSync`] and flushes dirty PSRAM cache lines via
/// [`writeback_esp32_psram_cache`] inside `on_quiesce_for_flash()` while Core 1
/// is parked under `Core1PauseGuard` prior to `FlashStorage` OTA/NVS writes.
#[cfg(target_arch = "xtensa")]
#[derive(Debug, Clone, Copy, Default)]
struct Esp32SharedPsramSync;

#[cfg(target_arch = "xtensa")]
impl FrameCacheSync for Esp32SharedPsramSync {
    #[inline]
    fn on_producer_acquire(&self, slot_index: usize, buf_addr: usize, buf_cap: usize) {
        CoherentFenceCacheSync.on_producer_acquire(slot_index, buf_addr, buf_cap);
    }

    #[inline]
    fn on_producer_publish(&self, slot_index: usize, buf_addr: usize, frame_len: usize) {
        CoherentFenceCacheSync.on_producer_publish(slot_index, buf_addr, frame_len);
    }

    #[inline]
    fn on_consumer_acquire(&self, slot_index: usize, buf_addr: usize, frame_len: usize) {
        CoherentFenceCacheSync.on_consumer_acquire(slot_index, buf_addr, frame_len);
    }

    #[inline]
    fn on_consumer_release(&self, slot_index: usize, buf_addr: usize, frame_len: usize) {
        CoherentFenceCacheSync.on_consumer_release(slot_index, buf_addr, frame_len);
    }

    #[inline]
    fn on_quiesce_for_flash(&self) {
        CoherentFenceCacheSync.on_quiesce_for_flash();
        writeback_esp32_psram_cache();
        CoherentFenceCacheSync.on_quiesce_for_flash();
    }
}

/// Lock-free 4-slot PSRAM zero-copy frame handle pool shared between Core 1
/// (`APP_CPU` camera producer) and Core 0 (`PRO_CPU` Port 80/81 servers).
#[cfg(target_arch = "xtensa")]
static FRAME_POOL: ZeroCopyFramePool<'static, Esp32SharedPsramSync> =
    ZeroCopyFramePool::new_unbound(Esp32SharedPsramSync);

#[cfg(target_arch = "xtensa")]
type FwFrameSource = ZeroCopyPoolSource<'static, 'static, Esp32SharedPsramSync>;

#[cfg(target_arch = "xtensa")]
type FwFramePin = ZeroCopyPoolPin<'static, 'static, Esp32SharedPsramSync>;

#[cfg(target_arch = "xtensa")]
static CORE1_PAUSE_STATE: Core1PauseState = Core1PauseState::new();

#[cfg(target_arch = "xtensa")]
static CORE1_ACTIVE: AtomicBool = AtomicBool::new(false);

#[cfg(target_arch = "xtensa")]
static HALT_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

/// Requests Core 1 to stop I2S0 capture and waits for epoch acknowledgement.
///
/// Nesting-safe (`AtomicU32` depth) and ABA-safe (monotonic epoch counter).
/// Refuses calls from `AppCpu` (`M-020`) and rolls back depth on timeout so
/// Core 1 is never stranded paused (`M-019`).
#[cfg(target_arch = "xtensa")]
#[esp_hal::ram]
fn pause_core1_camera_producer() -> bool {
    if Cpu::current() != Cpu::ProCpu {
        return false;
    }
    let ok = CORE1_PAUSE_STATE.begin_pause(
        CORE1_ACTIVE.load(Ordering::Acquire),
        2_000_000,
        feed_rtc_wdt,
    );
    if !ok {
        CORE1_SYNC_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
    }
    ok
}

/// Decrements Core 1 pause depth and, on `1 -> 0`, waits for Core 1 to clear
/// its epoch acknowledgement (`M-019`). Latches a fault on timeout so future
/// flash operations are refused.
#[cfg(target_arch = "xtensa")]
#[esp_hal::ram]
fn resume_core1_camera_producer() -> bool {
    if Cpu::current() != Cpu::ProCpu {
        return false;
    }
    let ok = CORE1_PAUSE_STATE.end_pause(
        CORE1_ACTIVE.load(Ordering::Acquire),
        2_000_000,
        feed_rtc_wdt,
    );
    if !ok {
        CORE1_SYNC_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
    }
    ok
}

/// Synchronously enforces `CS1_DIS = 1` / `CS0_DIS = 0` on `SPI1_PIN_REG`
/// with interrupts masked and SPI0/SPI1 idle polling (`M-172` / `C3-043`).
#[cfg(target_arch = "xtensa")]
#[esp_hal::ram]
fn ensure_spi1_flash_cs0_only() -> bool {
    const SPI0_EXT2_REG: *const u32 = 0x3FF4_30F8 as *const u32;
    const SPI1_CMD_REG: *const u32 = 0x3FF4_2000 as *const u32;
    const SPI1_EXT2_REG: *const u32 = 0x3FF4_20F8 as *const u32;
    const SPI1_PIN_REG: *mut u32 = 0x3FF4_2034 as *mut u32;
    const SPI_USR: u32 = 1u32 << 18;
    // JUSTIFICATION: Mask IRQs and wait for SPI0/SPI1 idle before RMW on
    // `SPI1_PIN_REG` so concurrent ISRs cannot race on SPI1 CS selection.
    // SAFETY:
    // 1. Preconditions: Called on Core 0 with Core 1 parked before flash I/O.
    // 2. Alignment: All SPI0/SPI1 addresses are 4-byte aligned MMIO.
    // 3. Provenance: Fixed ESP32 peripheral MMIO aperture.
    // 4. Aliasing: Volatile MMIO reads/writes form no Rust references.
    // 5. Synchronization: `rsil 15` masks interrupts; `wsr.ps` restores them.
    // 6. Panic Safety: Bounded spin loop cannot panic or unwind.
    unsafe {
        let saved_ps: u32;
        core::arch::asm!("rsil {0}, 15", out(reg) saved_ps);
        let mut spin = 0u32;
        while ((core::ptr::read_volatile(SPI0_EXT2_REG) & 0x7) != 0
            || (core::ptr::read_volatile(SPI1_EXT2_REG) & 0x7) != 0
            || (core::ptr::read_volatile(SPI1_CMD_REG) & SPI_USR) != 0)
            && spin < 100_000
        {
            spin = spin.wrapping_add(1);
        }
        let idle_ok = spin < 100_000;
        if idle_ok {
            let pin = core::ptr::read_volatile(SPI1_PIN_REG);
            // Enforce CS1_DIS = 1 (bit 1, PSRAM CS# disabled) and
            // CS0_DIS = 0 (bit 0, Flash CS# enabled).
            core::ptr::write_volatile(SPI1_PIN_REG, (pin | (1u32 << 1)) & !1u32);
        }
        core::arch::asm!("wsr.ps {0}; rsync", in(reg) saved_ps);
        idle_ok
    }
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn write_uart_line(line: &str) {
    esp_println::Printer::write_bytes(line.as_bytes());
    esp_println::Printer::write_bytes(b"\n");
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn write_uart_line2(prefix: &str, suffix: &str) {
    esp_println::Printer::write_bytes(prefix.as_bytes());
    write_uart_line(suffix);
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn write_kcam_line(body: &str) {
    write_uart_line2("[KLIPPER-CAM-RS] ", body);
}

/// Prints a formatted `[KLIPPER-CAM-RS]` UART line from a single `.cold.text`
/// site so call sites omit duplicate prefix and trailing newline literals.
#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn print_kcam_args(args: core::fmt::Arguments<'_>) {
    esp_println::println!("[KLIPPER-CAM-RS] {args}");
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn log_core1_resume_timeout(suffix: &str) {
    write_uart_line2("camera: Core 1 resume timed out", suffix);
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn log_core1_pause_timeout(action: &str) {
    esp_println::Printer::write_bytes(b"[KLIPPER-CAM-RS] ");
    write_uart_line2("[CORE1] pause timeout; ", action);
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn reboot_after_psram_quiesce(prefix: &str, sep: &str) -> ! {
    esp_println::Printer::write_bytes(b"[KLIPPER-CAM-RS] ");
    esp_println::Printer::write_bytes(prefix.as_bytes());
    write_uart_line2(sep, "deasserting PSRAM CS# and rebooting...");
    quiesce_psram_and_software_reset();
}

#[cfg(target_arch = "xtensa")]
struct XtensaCore1Park;

#[cfg(target_arch = "xtensa")]
impl klipper_cam_fw::Core1ParkControl for XtensaCore1Park {
    fn pause_core1(&self) -> bool {
        pause_core1_camera_producer()
    }

    fn resume_core1(&self) -> bool {
        let ok = resume_core1_camera_producer();
        if !ok {
            log_core1_resume_timeout(" after flash op");
        }
        ok
    }
}

#[cfg(target_arch = "xtensa")]
struct EspFlashAdapter<'d>(esp_storage::FlashStorage<'d>);

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
fn park_frame_pool_for_flash(
    err_msg: &str,
) -> Result<
    Option<klipper_cam_fw::PoolParkGuard<'static, 'static, Esp32SharedPsramSync>>,
    klipper_cam_fw::OtaError,
> {
    if !FRAME_POOL.is_bound() {
        return Ok(None);
    }
    match FRAME_POOL.begin_park(ParkMode::PreserveFrames) {
        Ok(pool_guard) => Ok(Some(pool_guard)),
        Err(_) => {
            OTA_FLASH_ERRORS.fetch_add(1, Ordering::Relaxed);
            write_uart_line(err_msg);
            Err(klipper_cam_fw::OtaError::FlashWriteError)
        }
    }
}

#[cfg(target_arch = "xtensa")]
impl klipper_cam_fw::OtaFlashStorage for EspFlashAdapter<'_> {
    #[cold]
    #[inline(never)]
    fn read_aligned(
        &mut self,
        offset: u32,
        buf: &mut [u8],
    ) -> Result<(), klipper_cam_fw::OtaError> {
        klipper_cam_fw::Core1PauseGuard::with_core1_paused(&XtensaCore1Park, || {
            let _pool_park = park_frame_pool_for_flash("[FLASH] begin_park failed before read")?;
            let _cache_guard = esp32_cam_wifi_mac::irq::FlashCacheDisabledGuard::enter();
            if !ensure_spi1_flash_cs0_only() {
                OTA_FLASH_ERRORS.fetch_add(1, Ordering::Relaxed);
                return Err(klipper_cam_fw::OtaError::FlashWriteError);
            }
            feed_rtc_wdt();
            // Note: `OtaError` has a single flash-I/O error variant
            // (`FlashWriteError`); log and count read errors distinctly.
            let res = self.0.read_nor(offset, buf).map_err(|_| {
                OTA_FLASH_ERRORS.fetch_add(1, Ordering::Relaxed);
                write_uart_line("[FLASH] read_nor failed");
                klipper_cam_fw::OtaError::FlashWriteError
            });
            feed_rtc_wdt();
            res
        })
    }

    #[cold]
    #[inline(never)]
    fn erase_range(&mut self, from: u32, to: u32) -> Result<(), klipper_cam_fw::OtaError> {
        const ERASE_CHUNK_BYTES: u32 = 64 * 1024;
        klipper_cam_fw::Core1PauseGuard::with_core1_paused(&XtensaCore1Park, || {
            let _pool_park = park_frame_pool_for_flash("[FLASH] begin_park failed before erase")?;
            let _cache_guard = esp32_cam_wifi_mac::irq::FlashCacheDisabledGuard::enter();
            let mut cur = from;
            while cur < to {
                if !ensure_spi1_flash_cs0_only() {
                    OTA_FLASH_ERRORS.fetch_add(1, Ordering::Relaxed);
                    return Err(klipper_cam_fw::OtaError::FlashWriteError);
                }
                let next = cur.saturating_add(ERASE_CHUNK_BYTES).min(to);
                feed_rtc_wdt();
                self.0.erase(cur, next).map_err(|_| {
                    OTA_FLASH_ERRORS.fetch_add(1, Ordering::Relaxed);
                    klipper_cam_fw::OtaError::FlashWriteError
                })?;
                feed_rtc_wdt();
                cur = next;
            }
            Ok(())
        })
    }

    #[cold]
    #[inline(never)]
    fn write_aligned(&mut self, offset: u32, data: &[u8]) -> Result<(), klipper_cam_fw::OtaError> {
        klipper_cam_fw::Core1PauseGuard::with_core1_paused(&XtensaCore1Park, || {
            let _pool_park = park_frame_pool_for_flash("[FLASH] begin_park failed before write")?;
            let _cache_guard = esp32_cam_wifi_mac::irq::FlashCacheDisabledGuard::enter();
            if !ensure_spi1_flash_cs0_only() {
                OTA_FLASH_ERRORS.fetch_add(1, Ordering::Relaxed);
                return Err(klipper_cam_fw::OtaError::FlashWriteError);
            }
            feed_rtc_wdt();
            let res = self.0.write_nor(offset, data).map_err(|_| {
                OTA_FLASH_ERRORS.fetch_add(1, Ordering::Relaxed);
                klipper_cam_fw::OtaError::FlashWriteError
            });
            feed_rtc_wdt();
            res
        })
    }
}

#[cfg(target_arch = "xtensa")]
static BOOT_RESET_REASON: AtomicU32 = AtomicU32::new(0);

/// Atomic once-guarded storage for the booted image's 64-byte SHA-256 hex
/// digest (`M-084` / `C3-018`).
#[cfg(target_arch = "xtensa")]
struct BootSha256Cell {
    // 0 = uninitialized, 1 = initializing, 2 = published immutable
    state: AtomicU8,
    buf: UnsafeCell<[u8; 64]>,
}

// JUSTIFICATION: Share one-time boot SHA-256 hex digest across static storage.
// SAFETY:
// 1. Preconditions: `state` transitions `0 -> 1 -> 2` via `AcqRel` CAS.
// 2. Alignment & Layout: `[u8; 64]` has 1-byte alignment in `.bss`.
// 3. Provenance & Lifetime: Static storage lives for `'static`.
// 4. Aliasing: Shared borrows form only after `state == 2` (`Acquire`);
//    no mutation is ever possible once `state != 0`.
// 5. Synchronization: Release store of `state = 2` pairs with Acquire load.
// 6. Panic Safety: Bare-metal firmware uses `panic = "abort"`.
#[cfg(target_arch = "xtensa")]
unsafe impl Sync for BootSha256Cell {}

#[cfg(target_arch = "xtensa")]
static APP_SHA256_CELL: BootSha256Cell = BootSha256Cell {
    state: AtomicU8::new(0),
    buf: UnsafeCell::new([0u8; 64]),
};

#[cfg(target_arch = "xtensa")]
fn init_boot_app_sha256(flash: &mut EspFlashAdapter<'_>, slot: OtaSlot) {
    use klipper_cam_fw::OtaFlashStorage as _;

    if APP_SHA256_CELL.state.load(Ordering::Acquire) != 0 {
        return;
    }

    #[repr(C, align(4))]
    struct AlignedFlashBuf32([u8; 32]);

    let (base_off, part_size): (u32, u32) = match slot {
        OtaSlot::Ota0 => (OTA_0_OFFSET, OTA_0_SIZE),
        OtaSlot::Ota1 => (OTA_1_OFFSET, OTA_1_SIZE),
    };

    let mut hdr_buf = AlignedFlashBuf32([0u8; 32]);
    if flash.read_aligned(base_off, &mut hdr_buf.0[..24]).is_err() {
        return;
    }
    let hdr = &hdr_buf.0[..24];
    let seg_count = hdr[1];
    if hdr[0] != 0xE9 || seg_count == 0 || seg_count > 16 || hdr[23] != 1 {
        return;
    }

    let mut pos: u32 = 24;
    let mut seg_idx: u8 = 0;
    while seg_idx < seg_count {
        let Some(abs_off) = base_off.checked_add(pos) else {
            return;
        };
        let aligned_off = abs_off & !3;
        let shift = (abs_off & 3) as usize;
        let read_len = if shift == 0 { 8usize } else { 12usize };
        let mut seg_buf = AlignedFlashBuf32([0u8; 32]);
        if flash
            .read_aligned(aligned_off, &mut seg_buf.0[..read_len])
            .is_err()
        {
            return;
        }
        let seg_hdr = &seg_buf.0[shift..shift + 8];
        let _load_addr = u32::from_le_bytes([seg_hdr[0], seg_hdr[1], seg_hdr[2], seg_hdr[3]]);
        let data_len = u32::from_le_bytes([seg_hdr[4], seg_hdr[5], seg_hdr[6], seg_hdr[7]]);
        if data_len > part_size {
            return;
        }
        let Some(after_hdr) = pos.checked_add(8) else {
            return;
        };
        let Some(after_seg) = after_hdr.checked_add(data_len) else {
            return;
        };
        if after_seg > part_size {
            return;
        }
        pos = after_seg;
        seg_idx += 1;
    }

    let Some(sha_pre) = pos.checked_add(16) else {
        return;
    };
    let sha_off = sha_pre & !15;
    let Some(sha_end) = sha_off.checked_add(32) else {
        return;
    };
    if sha_end > part_size {
        return;
    }
    let Some(abs_sha_off) = base_off.checked_add(sha_off) else {
        return;
    };
    let mut digest_buf = AlignedFlashBuf32([0u8; 32]);
    if flash.read_aligned(abs_sha_off, &mut digest_buf.0).is_err() {
        return;
    }

    if APP_SHA256_CELL
        .state
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    // JUSTIFICATION: Populate static 64-byte SHA-256 hex buffer exactly once
    // while holding exclusive `state == 1` via `compare_exchange`.
    // SAFETY:
    // 1. Preconditions: `APP_SHA256_CELL.state` transitioned `0 -> 1` once.
    // 2. Alignment: `[u8; 64]` has alignment 1 and is statically allocated.
    // 3. Provenance & Lifetime: `APP_SHA256_CELL` lives in `.bss` for `'static`.
    // 4. Aliasing: No shared references can be formed until `state == 2`.
    // 5. Volatile Semantics: Published via `Ordering::Release` store of `2`.
    // 6. Panic Safety: `format_sha256_hex` writes bounded indices `0..64`.
    let ok = unsafe {
        let hex_out = &mut *APP_SHA256_CELL.buf.get();
        format_sha256_hex(&digest_buf.0, hex_out).len() == 64
    };
    APP_SHA256_CELL
        .state
        .store(if ok { 2 } else { 0 }, Ordering::Release);
}

#[cfg(target_arch = "xtensa")]
fn boot_app_sha256_str() -> &'static str {
    if APP_SHA256_CELL.state.load(Ordering::Acquire) != 2 {
        return "unknown";
    }
    // JUSTIFICATION: Borrow immutable `'static` SHA-256 hex buffer after
    // atomic `state == 2` publication.
    // SAFETY:
    // 1. Preconditions: `APP_SHA256_CELL.state` observed as `2` via `Acquire`.
    // 2. Alignment: `[u8; 64]` has 1-byte alignment.
    // 3. Provenance & Lifetime: Static `.bss` buffer lives for `'static`.
    // 4. Aliasing: Never mutated again once `state == 2`.
    // 5. Volatile Semantics: Synchronized via Acquire/Release `AtomicU8`.
    // 6. Panic Safety: Fallible `from_utf8` match cannot panic or unwind.
    let bytes: &'static [u8; 64] = unsafe { &*APP_SHA256_CELL.buf.get() };
    core::str::from_utf8(bytes).unwrap_or("unknown")
}

#[cfg(target_arch = "xtensa")]
#[esp_hal::ram]
fn detect_booted_ota_manager_from_mmu() -> Option<OtaSlot> {
    const DPORT_PRO_FLASH_MMU_TABLE: *const u32 = 0x3FF1_0000 as *const u32;
    // ESP32 Errata 3.10: DPORT reads require single-core execution or peer
    // stall and masked interrupts.
    if Cpu::current() != Cpu::ProCpu || CORE1_ACTIVE.load(Ordering::Acquire) {
        return None;
    }
    // JUSTIFICATION: Read hardware MMU table entries for DROM and IROM to
    // identify which OTA flash partition (`ota_0` vs `ota_1`) is mapped, with
    // zero SPI NOR flash commands during early cold boot.
    // SAFETY:
    // 1. Preconditions: Verified single-core `ProCpu` execution with IRQs off.
    // 2. Alignment: `0x3FF1_0000` and `+77 * 4` are 4-byte aligned `u32` MMIO.
    // 3. Provenance & Lifetime: Fixed ESP32 DPORT MMIO aperture.
    // 4. Aliasing: Read-only volatile MMIO inspection forms no Rust references.
    // 5. Synchronization: Single-core read with interrupts masked (`rsil 15`).
    // 6. Unwind safety: Volatile register reads cannot panic or unwind.
    let (drom_entry, irom_entry) = unsafe {
        let saved_ps: u32;
        core::arch::asm!("rsil {0}, 15", out(reg) saved_ps);
        let drom = core::ptr::read_volatile(DPORT_PRO_FLASH_MMU_TABLE);
        let irom = core::ptr::read_volatile(DPORT_PRO_FLASH_MMU_TABLE.wrapping_add(77));
        core::arch::asm!("wsr.ps {0}; rsync", in(reg) saved_ps);
        (drom, irom)
    };
    decode_ota_slot_from_mmu_entries(drom_entry, irom_entry)
}

#[cfg(target_arch = "xtensa")]
#[inline(never)]
fn load_boot_otadata_and_sha256(
    flash_adapter: &mut EspFlashAdapter<'_>,
    mmu_booted_slot: Option<OtaSlot>,
) {
    let active_ota_slot = match klipper_cam_fw::OtaDataManager::load_from_flash(flash_adapter) {
        Ok(loaded) => {
            let flash_slot = loaded.active_slot();
            if mmu_booted_slot.is_some_and(|s| s != flash_slot) {
                print_kcam_args(format_args!(
                    "[OTA] Warning: otadata slot {:?} != MMU {:?}; flash wins",
                    flash_slot, mmu_booted_slot
                ));
            }
            // Missing runtime slot is unreachable after boot init and has the same no-op continuation.
            let _ = FIRMWARE_RUNTIME.with_mut(|rt| {
                rt.server.ota_manager = loaded;
            });
            flash_slot
        }
        Err(err) => {
            OTA_FLASH_ERRORS.fetch_add(1, Ordering::Relaxed);
            let fallback = mmu_booted_slot.unwrap_or_else(|| {
                write_kcam_line("[OTA] Warning: MMU slot unknown; defaulting to Ota0");
                OtaSlot::Ota0
            });
            print_kcam_args(format_args!(
                "[OTA] Failed to load otadata ({:?}); using MMU {:?}",
                err, fallback
            ));
            fallback
        }
    };
    init_boot_app_sha256(flash_adapter, active_ota_slot);
}

#[cfg(target_arch = "xtensa")]
const RTC_BREADCRUMB_MAGIC_HI: u32 = 0xA5A5_0000;

/// ESP32 `RTC_CNTL_STORE6_REG` (`DR_REG_RTCCNTL_BASE + 0xB8`):
/// Bits `[31:16]` = `0xA5A5` magic, bits `[15:0]` = `boot_count` (`u16`).
#[cfg(target_arch = "xtensa")]
const RTC_CNTL_STORE6_REG: *mut u32 = 0x3FF4_80B8 as *mut u32;

/// ESP32 `RTC_CNTL_STORE7_REG` (`DR_REG_RTCCNTL_BASE + 0xBC`):
/// Bits `[31:24]` = `0xA5` magic, bits `[23:16]` = `aid`,
/// bits `[15:8]` = `channel`, bits `[7:0]` = `stage`.
#[cfg(target_arch = "xtensa")]
const RTC_CNTL_STORE7_REG: *mut u32 = 0x3FF4_80BC as *mut u32;

#[cfg(target_arch = "xtensa")]
#[esp_hal::ram]
fn feed_rtc_wdt() {
    const RTC_CNTL_WDTFEED_REG: *mut u32 = 0x3FF4_80A0 as *mut u32;
    const RTC_CNTL_WDTWPROTECT_REG: *mut u32 = 0x3FF4_80A4 as *mut u32;
    const RTC_CNTL_WDT_WKEY: u32 = 0x50D8_3AA1;
    // JUSTIFICATION: Hardware RTC watchdog timer register feed operation.
    // SAFETY: RTC_CNTL_WDT registers are valid MMIO addresses.
    unsafe {
        core::ptr::write_volatile(RTC_CNTL_WDTWPROTECT_REG, RTC_CNTL_WDT_WKEY);
        core::ptr::write_volatile(RTC_CNTL_WDTFEED_REG, 1u32 << 31);
        core::ptr::write_volatile(RTC_CNTL_WDTWPROTECT_REG, 0);
    }
}

#[cfg(target_arch = "xtensa")]
#[esp_hal::ram]
fn arm_rtc_wdt_15s() {
    const RTC_CNTL_INT_ENA_REG: *mut u32 = 0x3FF4_8040 as *mut u32;
    const RTC_CNTL_INT_CLR_REG: *mut u32 = 0x3FF4_8048 as *mut u32;
    const RTC_CNTL_WDTCONFIG0_REG: *mut u32 = 0x3FF4_808C as *mut u32;
    const RTC_CNTL_WDTCONFIG1_REG: *mut u32 = 0x3FF4_8090 as *mut u32;
    const RTC_CNTL_WDTFEED_REG: *mut u32 = 0x3FF4_80A0 as *mut u32;
    const RTC_CNTL_WDTWPROTECT_REG: *mut u32 = 0x3FF4_80A4 as *mut u32;
    const RTC_CNTL_WDT_WKEY: u32 = 0x50D8_3AA1;
    // WDT_EN (bit 31) | WDT_STG0 = 4 (RESET_RTC, bits 28..=30) |
    // WDT_CPU_RESET_LENGTH = 7 (bits 14..=16) | WDT_SYS_RESET_LENGTH = 7
    // (bits 11..=13) | WDT_FLASHBOOT_MOD_EN (bit 10) |
    // PROCPU_RESET_EN (bit 9) | APPCPU_RESET_EN (bit 8) | PAUSE_IN_SLP (bit 7)
    const WDT_CFG0_VAL: u32 = (1u32 << 31)
        | (4u32 << 28)
        | (7u32 << 14)
        | (7u32 << 11)
        | (1u32 << 10)
        | (1u32 << 9)
        | (1u32 << 8)
        | (1u32 << 7);
    // JUSTIFICATION: Hardware RTC watchdog timer 15-second arming configuration.
    // SAFETY: RTC_CNTL_WDT registers are valid MMIO addresses.
    unsafe {
        core::ptr::write_volatile(RTC_CNTL_INT_ENA_REG, 0);
        core::ptr::write_volatile(RTC_CNTL_INT_CLR_REG, 0xFFFF_FFFF);
        core::ptr::write_volatile(RTC_CNTL_WDTWPROTECT_REG, RTC_CNTL_WDT_WKEY);
        core::ptr::write_volatile(RTC_CNTL_WDTCONFIG1_REG, 15 * 150_000);
        core::ptr::write_volatile(RTC_CNTL_WDTCONFIG0_REG, WDT_CFG0_VAL);
        core::ptr::write_volatile(RTC_CNTL_WDTFEED_REG, 1u32 << 31);
        core::ptr::write_volatile(RTC_CNTL_WDTWPROTECT_REG, 0);
    }
}

/// Applies `ESP-IDF v5.5.4` (`rtc_init.c:30-31, 102-107` and
/// `phy_init.c:434-448`) Wi-Fi/RF modem force power-down and isolation during
/// early peripheral initialization, releases any latched RTC/digital pad holds,
/// and pulses `MODEM_RESET_FIELD_WHEN_PU` when powering the Wi-Fi domain on.
#[cfg(target_arch = "xtensa")]
#[esp_hal::ram]
fn esp_rtc_wifi_force_pd(enable_pd: bool) {
    const DPORT_CORE_RST_EN_REG: *mut u32 = 0x3FF0_00D0 as *mut u32;
    const DPORT_WIFI_CLK_EN_REG: *mut u32 = 0x3FF0_00CC as *mut u32;
    const RTC_CNTL_DIG_PWC_REG: *mut u32 = 0x3FF4_8084 as *mut u32;
    const RTC_CNTL_DIG_ISO_REG: *mut u32 = 0x3FF4_8088 as *mut u32;
    const RTC_CNTL_HOLD_FORCE_REG: *mut u32 = 0x3FF4_80C8 as *mut u32;
    const RTC_IO_DIG_PAD_HOLD_REG: *mut u32 = 0x3FF4_8474 as *mut u32;
    const MODEM_RESET_FIELD_WHEN_PU: u32 = 0x21D;
    const RTC_CNTL_WIFI_FORCE_PD: u32 = 1u32 << 17;
    const RTC_CNTL_WIFI_FORCE_ISO: u32 = 1u32 << 28;
    const RTC_CNTL_DG_PAD_FORCE_HOLD: u32 = 1u32 << 15;
    const RTC_CNTL_DG_PAD_FORCE_UNHOLD: u32 = 1u32 << 14;
    const RTC_CNTL_DG_PAD_FORCE_ISO: u32 = 1u32 << 13;
    const RTC_CNTL_DG_PAD_FORCE_NOISO: u32 = 1u32 << 12;
    const RTC_CNTL_DG_PAD_AUTOHOLD_EN: u32 = 1u32 << 11;
    const RTC_CNTL_DG_PAD_MASK: u32 = RTC_CNTL_DG_PAD_FORCE_HOLD
        | RTC_CNTL_DG_PAD_FORCE_UNHOLD
        | RTC_CNTL_DG_PAD_FORCE_ISO
        | RTC_CNTL_DG_PAD_FORCE_NOISO
        | RTC_CNTL_DG_PAD_AUTOHOLD_EN;

    // JUSTIFICATION: Hardware RTC power control and Wi-Fi modem isolation.
    // SAFETY: RTC_CNTL, RTC_IO, and DPORT registers are valid MMIO addresses.
    unsafe {
        core::ptr::write_volatile(RTC_CNTL_HOLD_FORCE_REG, 0);
        core::ptr::write_volatile(RTC_IO_DIG_PAD_HOLD_REG, 0);
        let iso = core::ptr::read_volatile(RTC_CNTL_DIG_ISO_REG) & !RTC_CNTL_DG_PAD_MASK;
        let pwc = core::ptr::read_volatile(RTC_CNTL_DIG_PWC_REG);
        if enable_pd {
            core::ptr::write_volatile(RTC_CNTL_DIG_ISO_REG, iso | RTC_CNTL_WIFI_FORCE_ISO);
            core::ptr::write_volatile(RTC_CNTL_DIG_PWC_REG, pwc | RTC_CNTL_WIFI_FORCE_PD);
        } else {
            core::ptr::write_volatile(DPORT_WIFI_CLK_EN_REG, u32::MAX);
            let _ = core::ptr::read_volatile(DPORT_WIFI_CLK_EN_REG);
            core::ptr::write_volatile(RTC_CNTL_DIG_PWC_REG, pwc & !RTC_CNTL_WIFI_FORCE_PD);
            for _ in 0..3600u32 {
                core::hint::spin_loop();
            }
            let rst = core::ptr::read_volatile(DPORT_CORE_RST_EN_REG);
            core::ptr::write_volatile(DPORT_CORE_RST_EN_REG, rst | MODEM_RESET_FIELD_WHEN_PU);
            let _ = core::ptr::read_volatile(DPORT_CORE_RST_EN_REG);
            core::ptr::write_volatile(DPORT_CORE_RST_EN_REG, rst & !MODEM_RESET_FIELD_WHEN_PU);
            let _ = core::ptr::read_volatile(DPORT_CORE_RST_EN_REG);
            core::ptr::write_volatile(RTC_CNTL_DIG_ISO_REG, iso & !RTC_CNTL_WIFI_FORCE_ISO);
        }
    }
}

#[cfg(target_arch = "xtensa")]
struct BreadcrumbPrevSummary {
    new_boots: u32,
    prev_magic: u32,
    prev_boots: u32,
    prev_reset: u32,
    prev_stage: u32,
    prev_ch: u32,
    prev_aid: u32,
}

#[cfg(target_arch = "xtensa")]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".text.boot_cold")]
fn record_boot_breadcrumb_rtc_init(reset_reason: u32) -> BreadcrumbPrevSummary {
    // JUSTIFICATION: Hardware RTC store register read for boot breadcrumb.
    // SAFETY: RTC_CNTL_STORE6_REG is a valid MMIO register address.
    let raw6 = unsafe { core::ptr::read_volatile(RTC_CNTL_STORE6_REG) };
    // JUSTIFICATION: Hardware RTC store register read for boot breadcrumb.
    // SAFETY: RTC_CNTL_STORE7_REG is a valid MMIO register address.
    let raw7 = unsafe { core::ptr::read_volatile(RTC_CNTL_STORE7_REG) };

    let prev_magic = raw6 & 0xFFFF_0000;
    let prev_boots = if prev_magic == RTC_BREADCRUMB_MAGIC_HI {
        raw6 & 0x0000_FFFF
    } else {
        0
    };
    let (prev_stage, prev_ch, prev_aid) = if (raw7 >> 24) == 0xA5 {
        (raw7 & 0xFF, (raw7 >> 8) & 0xFF, (raw7 >> 16) & 0xFF)
    } else {
        (0, 0, 0)
    };

    let new_boots = (prev_boots.wrapping_add(1)) & 0xFFFF;
    // JUSTIFICATION: Hardware RTC store register write for boot breadcrumb.
    // SAFETY: RTC_CNTL_STORE6/7 registers are valid MMIO addresses.
    unsafe {
        core::ptr::write_volatile(RTC_CNTL_STORE6_REG, RTC_BREADCRUMB_MAGIC_HI | new_boots);
        core::ptr::write_volatile(
            RTC_CNTL_STORE7_REG,
            (0xA5u32 << 24) | ((prev_aid & 0xFF) << 16) | ((prev_ch & 0xFF) << 8) | 1,
        );
    }

    BreadcrumbPrevSummary {
        new_boots,
        prev_magic,
        prev_boots,
        prev_reset: reset_reason,
        prev_stage,
        prev_ch,
        prev_aid,
    }
}

#[cfg(target_arch = "xtensa")]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".text.boot_cold")]
fn record_boot_breadcrumb_post_wifi(stage: u32, ch: u8, aid: u16) {
    let val =
        (0xA5u32 << 24) | ((aid as u32 & 0xFF) << 16) | ((ch as u32 & 0xFF) << 8) | (stage & 0xFF);
    // JUSTIFICATION: Hardware RTC store register write for Wi-Fi breadcrumb.
    // SAFETY: RTC_CNTL_STORE7_REG is a valid MMIO register address.
    unsafe {
        core::ptr::write_volatile(RTC_CNTL_STORE7_REG, val);
    }
}

#[cfg(target_arch = "xtensa")]
fn now_millis() -> u64 {
    esp_hal::time::Instant::now()
        .duration_since_epoch()
        .as_millis()
}

#[cfg(target_arch = "xtensa")]
fn smol_now() -> smoltcp::time::Instant {
    smoltcp::time::Instant::from_micros(
        esp_hal::time::Instant::now()
            .duration_since_epoch()
            .as_micros() as i64,
    )
}

#[cfg(target_arch = "xtensa")]
fn sta_state_code(state: StaState) -> u8 {
    match state {
        StaState::Idle => 0,
        StaState::Scanning => 1,
        StaState::AuthWait => 2,
        StaState::SaeCommitWait => 3,
        StaState::SaeConfirmWait => 4,
        StaState::FtAuthWait => 5,
        StaState::AssocWait => 6,
        StaState::ReassocWait => 7,
        StaState::FourWayWait => 8,
        StaState::Connected => 9,
        StaState::Disconnected => 10,
    }
}

#[cfg(target_arch = "xtensa")]
fn sta_error_code(err: Option<StaError>) -> u16 {
    match err {
        None => 0,
        Some(StaError::InvalidConfig) => 1,
        Some(StaError::NoSuitableAp) => 2,
        Some(StaError::Frame(_)) => 3,
        Some(StaError::Handshake(_)) => 4,
        Some(StaError::ReplayDetected) => 5,
        Some(StaError::Hardware(_)) => 6,
        Some(StaError::Phy(_)) => 7,
        Some(StaError::NotConnected) => 8,
        Some(StaError::BufferTooSmall) => 9,
        Some(_) => 15,
    }
}

#[cfg(target_arch = "xtensa")]
fn send_arp_announce(
    net_device: &mut FwWifiDriver,
    mac: [u8; 6],
    src_ip: [u8; 4],
    target_ip: [u8; 4],
) {
    use smoltcp::phy::{Device as _, TxToken as _};

    if let Some(tx_tok) = net_device.transmit(smol_now()) {
        tx_tok.consume(42, |buf| {
            // Destination MAC: Broadcast (FF:FF:FF:FF:FF:FF)
            buf[0..6].copy_from_slice(&[0xFF; 6]);
            // Source MAC
            buf[6..12].copy_from_slice(&mac);
            // EtherType: ARP (0x0806)
            buf[12] = 0x08;
            buf[13] = 0x06;
            // Hardware type: Ethernet (1), Protocol type: IPv4 (0x0800)
            buf[14..20].copy_from_slice(&[0x00, 0x01, 0x08, 0x00, 0x06, 0x04]);
            // Opcode: ARP Request (1)
            buf[20] = 0x00;
            buf[21] = 0x01;
            // Sender Hardware Address (MAC) + Sender Protocol Address (src_ip)
            buf[22..28].copy_from_slice(&mac);
            buf[28..32].copy_from_slice(&src_ip);
            // Target Hardware Address (00:00:00:00:00:00) +
            // Target Protocol Address (target_ip)
            buf[32..38].copy_from_slice(&[0x00; 6]);
            buf[38..42].copy_from_slice(&target_ip);
        });
    }
}

#[cfg(target_arch = "xtensa")]
#[cfg_attr(target_arch = "xtensa", link_section = ".hot.text")]
fn enqueue_tcp_sliding_window(
    sock: &mut smoltcp::socket::tcp::Socket<'_>,
    buf: &[u8],
    tx_off: &mut usize,
    tx_len: usize,
) {
    let plan = plan_tcp_window_chunk(
        *tx_off,
        tx_len,
        buf.len(),
        sock.send_queue(),
        sock.send_capacity(),
        sock.can_send(),
    );
    if let Ok(Some(range)) = plan {
        let seg = &buf[range.start..range.end];
        if let Ok(sent) = sock.send_slice(seg) {
            if sent > 0 && sent < seg.len() {
                FW_STATS.inc_send_partial();
            }
            *tx_off += sent;
        }
    }
}

#[cfg(target_arch = "xtensa")]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".hot.text")]
fn enqueue_hdr_and_payload_zero_copy(
    sock: &mut smoltcp::socket::tcp::Socket<'_>,
    hdr: &[u8],
    payload: &[u8],
    tx_off: &mut usize,
    max_inflight_bytes: usize,
    chunk_bytes: usize,
) {
    let mut chunk_rem = chunk_bytes;
    for _ in 0..ZERO_COPY_ENQUEUE_MAX_STEPS {
        let step = plan_hdr_payload_step_with_inflight(
            *tx_off,
            hdr.len(),
            payload.len(),
            sock.send_queue(),
            sock.send_capacity(),
            max_inflight_bytes,
            chunk_rem,
            sock.can_send(),
        );
        let Ok(Some(seg_kind)) = step else {
            break;
        };
        let seg = match seg_kind {
            ZeroCopySegment::Header(r) => &hdr[r.start..r.end],
            ZeroCopySegment::Payload(r) => &payload[r.start..r.end],
        };
        if seg.is_empty() {
            break;
        }
        match sock.send_slice(seg) {
            Ok(0) | Err(_) => break,
            Ok(sent) => {
                if sent < seg.len() {
                    FW_STATS.inc_send_partial();
                }
                *tx_off += sent;
                chunk_rem = chunk_rem.saturating_sub(sent);
            }
        }
    }
}

#[cfg(target_arch = "xtensa")]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".hot.text")]
fn poll_net_device(net_device: &mut FwWifiDriver, now_ms: u64) -> Result<(), DriverError> {
    if net_device.is_isr_rx_owned() {
        let result = net_device.poll_with_isr_rx(now_ms, wifi_mac_isr_opt_in::raw_rx_queue(), None);
        // A halted RX DMA raises no interrupt. The poll path sees the halt and
        // asks for one pass of the RX service here.
        if esp32_cam_wifi_mac::irq::WIFI_IRQ_NOTIFY.is_rx_service_requested() {
            wifi_mac_isr_opt_in::service_rx();
        }
        result
    } else {
        net_device.poll(now_ms)
    }
}

#[cfg(target_arch = "xtensa")]
#[cfg_attr(target_arch = "xtensa", link_section = ".hot.text")]
fn poll_net_burst(
    iface: &mut smoltcp::iface::Interface,
    net_device: &mut FwWifiDriver,
    sockets: &mut smoltcp::iface::SocketSet<'_>,
) {
    let t0 = ccount();
    let now0 = smol_now();
    if poll_net_device(net_device, u64::try_from(now0.total_millis()).unwrap_or(0)).is_err() {
        NET_POLL_ERRORS.fetch_add(1, Ordering::Relaxed);
    }
    let mut all_idle = false;
    for _ in 0..POLL_NET_BURST_MAX_ITERS {
        let now = smol_now();
        let poll_res = iface.poll(now, net_device, sockets);
        let sample = NetBurstSample {
            iface_had_work: poll_res != smoltcp::iface::PollResult::None,
            poll_delay_zero: iface.poll_delay(now, sockets) == Some(smoltcp::time::Duration::ZERO),
            rx_queue_len: net_device.rx_queue_len(),
            can_accept_tx: net_device.can_accept_tx(),
            tx_in_flight: net_device.is_tx_in_flight(),
            wmm_tx_queue_len: net_device.wmm_tx_queue_len(),
        };
        match classify_net_burst_step(sample, POLL_NET_BURST_MAX_ITERS) {
            Ok(NetBurstStep::IdleDone) | Err(_) => {
                all_idle = true;
                break;
            }
            Ok(NetBurstStep::BackpressureRepoll) => {
                let now_mid = smol_now();
                if poll_net_device(
                    net_device,
                    u64::try_from(now_mid.total_millis()).unwrap_or(0),
                )
                .is_err()
                {
                    NET_POLL_ERRORS.fetch_add(1, Ordering::Relaxed);
                }
                if is_tx_backpressured(
                    net_device.rx_queue_len(),
                    net_device.can_accept_tx(),
                    net_device.is_tx_in_flight(),
                    net_device.wmm_tx_queue_len(),
                ) {
                    break;
                }
            }
            Ok(NetBurstStep::Continue) => {}
        }
    }
    if should_flush_tx_burst(
        all_idle,
        net_device.is_tx_in_flight(),
        net_device.wmm_tx_queue_len(),
    ) {
        net_device.flush_tx_burst();
    }
    FW_STATS.add_c0_net_cycles(ccount().wrapping_sub(t0));
}

#[cfg(target_arch = "xtensa")]
#[esp_hal::ram]
fn hold_psram_cs_high_safe() {
    const GPIO_OUT_W1TS_REG: *mut u32 = 0x3FF4_4008 as *mut u32;
    const GPIO_ENABLE_W1TS_REG: *mut u32 = 0x3FF4_4024 as *mut u32;
    const GPIO_FUNC16_OUT_SEL_CFG_REG: *mut u32 = 0x3FF4_4570 as *mut u32;
    const IO_MUX_GPIO16_REG: *mut u32 = 0x3FF4_904C as *mut u32;
    const SIG_GPIO_OUT_IDX: u32 = 0x100;
    // MCU_SEL = Function 2 (GPIO = 2 << 12), FUN_IE = 1 << 9,
    // FUN_WPU = 1 << 8, FUN_DRV = 2 << 10
    const IO_MUX_GPIO16_WPU_GPIO: u32 = (2 << 12) | (2 << 10) | (1 << 9) | (1 << 8);

    // JUSTIFICATION: Direct GPIO MMIO configuration to hold PSRAM CS# HIGH.
    // SAFETY: GPIO MMIO registers are valid addresses in peripheral space.
    unsafe {
        core::ptr::write_volatile(GPIO_OUT_W1TS_REG, 1 << 16);
        core::ptr::write_volatile(GPIO_FUNC16_OUT_SEL_CFG_REG, SIG_GPIO_OUT_IDX);
        core::ptr::write_volatile(IO_MUX_GPIO16_REG, IO_MUX_GPIO16_WPU_GPIO);
        core::ptr::write_volatile(GPIO_ENABLE_W1TS_REG, 1 << 16);
    }
}

/// Suspends PRO CPU SPI0 flash/PSRAM cache if enabled, returning prior enable
/// state (`M-083` / `C3-017`). Caller must execute from IRAM with IRQs masked.
#[cfg(target_arch = "xtensa")]
#[esp_hal::ram]
fn suspend_pro_spi_cache() -> Option<bool> {
    const DPORT_PRO_CACHE_CTRL_REG: *mut u32 = 0x3FF0_0040 as *mut u32;
    const SPI0_EXT2_REG: *const u32 = 0x3FF4_30F8 as *const u32;
    const PRO_CACHE_ENABLE: u32 = 1u32 << 3;
    // JUSTIFICATION: Suspend PRO CPU SPI0 cache before SPI1 PSRAM commands so
    // cache fills cannot contend with SPI1 QPI mode transitions.
    // SAFETY: Runs from IRAM with interrupts masked and single-core execution.
    unsafe {
        let mut spin = 0u32;
        while (core::ptr::read_volatile(SPI0_EXT2_REG) & 0x7) != 0 && spin < 100_000 {
            spin = spin.wrapping_add(1);
        }
        if spin >= 100_000 {
            return None;
        }
        let ctrl = core::ptr::read_volatile(DPORT_PRO_CACHE_CTRL_REG);
        let was_enabled = (ctrl & PRO_CACHE_ENABLE) != 0;
        if was_enabled {
            core::ptr::write_volatile(DPORT_PRO_CACHE_CTRL_REG, ctrl & !PRO_CACHE_ENABLE);
            let _ = core::ptr::read_volatile(DPORT_PRO_CACHE_CTRL_REG);
        }
        Some(was_enabled)
    }
}

/// Re-enables PRO CPU SPI0 cache (with flush) if `was_enabled` is true.
#[cfg(target_arch = "xtensa")]
#[esp_hal::ram]
fn resume_pro_spi_cache(was_enabled: bool) {
    if !was_enabled {
        return;
    }
    const DPORT_PRO_CACHE_CTRL_REG: *mut u32 = 0x3FF0_0040 as *mut u32;
    const PRO_CACHE_ENABLE: u32 = 1u32 << 3;
    const PRO_CACHE_FLUSH_ENA: u32 = 1u32 << 4;
    const PRO_CACHE_FLUSH_DONE: u32 = 1u32 << 5;
    // JUSTIFICATION: Flush and re-enable PRO CPU SPI0 cache after SPI1 PSRAM
    // transition completes.
    // SAFETY: Runs from IRAM with interrupts masked; MMIO address is valid.
    unsafe {
        let ctrl = core::ptr::read_volatile(DPORT_PRO_CACHE_CTRL_REG);
        core::ptr::write_volatile(DPORT_PRO_CACHE_CTRL_REG, ctrl & !PRO_CACHE_FLUSH_ENA);
        core::ptr::write_volatile(DPORT_PRO_CACHE_CTRL_REG, ctrl | PRO_CACHE_FLUSH_ENA);
        let mut spin = 0u32;
        while (core::ptr::read_volatile(DPORT_PRO_CACHE_CTRL_REG) & PRO_CACHE_FLUSH_DONE) == 0
            && spin < 100_000
        {
            spin = spin.wrapping_add(1);
        }
        let after = core::ptr::read_volatile(DPORT_PRO_CACHE_CTRL_REG);
        core::ptr::write_volatile(
            DPORT_PRO_CACHE_CTRL_REG,
            (after & !PRO_CACHE_FLUSH_ENA) | PRO_CACHE_ENABLE,
        );
        let _ = core::ptr::read_volatile(DPORT_PRO_CACHE_CTRL_REG);
    }
}

/// Restores `GPIO_ENABLE` bits 16 and 17 to their saved pre-transaction values
/// (`M-085` / `C3-019`) via the `esp-hal` GPIO PAC.
#[cfg(target_arch = "xtensa")]
#[esp_hal::ram]
fn restore_gpio16_17_enable(saved_gpio_en: u32) {
    let mask = (1u32 << 16) | (1u32 << 17);
    let to_clear = mask & !saved_gpio_en;
    let to_set = mask & saved_gpio_en;
    let gpio = esp_hal::peripherals::GPIO::regs();
    if to_clear != 0 {
        // JUSTIFICATION: Restore GPIO16/17 output-enable bits after SPI1 op.
        // SAFETY: Writing only bits 16-17 to W1TC affects only PSRAM CS/CLK.
        gpio.enable_w1tc().write(|w| unsafe { w.bits(to_clear) });
    }
    if to_set != 0 {
        // JUSTIFICATION: Restore GPIO16/17 output-enable bits after SPI1 op.
        // SAFETY: Writing only bits 16-17 to W1TS affects only PSRAM CS/CLK.
        gpio.enable_w1ts().write(|w| unsafe { w.bits(to_set) });
    }
}

/// Sends an 8-bit PSRAM command (`0xF5` in 4-bit QPI mode when
/// `qpi_mode == true`, or `0x35` in 1-bit SPI mode when `qpi_mode == false`)
/// over the hardware `SPI1` controller
/// using `SPI1_CS1` (`GPIO 16`) and `SPICLK` (`GPIO 17`), ported directly from
/// `ESP-IDF v5.5.4` `esp_psram_impl_quad.c:250-535`.
///
/// Never disconnects or bit-bangs `SPI0`/`SPI1` data pads (`SD0..SD3`).
#[cfg(target_arch = "xtensa")]
#[esp_hal::ram]
fn psram_spi1_cmd(qpi_mode: bool, cmd_byte: u8) -> bool {
    const DPORT_HOST_INF_SEL_REG: *mut u32 = 0x3FF0_00BC as *mut u32;
    const SPI0_PIN_REG: *mut u32 = 0x3FF4_3034 as *mut u32;
    const SPI0_EXT2_REG: *const u32 = 0x3FF4_30F8 as *const u32;
    const SPI1_CMD_REG: *mut u32 = 0x3FF4_2000 as *mut u32;
    const SPI1_ADDR_REG: *mut u32 = 0x3FF4_2004 as *mut u32;
    const SPI1_CTRL_REG: *mut u32 = 0x3FF4_2008 as *mut u32;
    const SPI1_CLOCK_REG: *mut u32 = 0x3FF4_2018 as *mut u32;
    const SPI1_USER_REG: *mut u32 = 0x3FF4_201C as *mut u32;
    const SPI1_USER1_REG: *mut u32 = 0x3FF4_2020 as *mut u32;
    const SPI1_USER2_REG: *mut u32 = 0x3FF4_2024 as *mut u32;
    const SPI1_MOSI_DLEN_REG: *mut u32 = 0x3FF4_2028 as *mut u32;
    const SPI1_MISO_DLEN_REG: *mut u32 = 0x3FF4_202C as *mut u32;
    const SPI1_PIN_REG: *mut u32 = 0x3FF4_2034 as *mut u32;
    const SPI1_W0_REG: *mut u32 = 0x3FF4_2080 as *mut u32;
    const SPI1_EXT2_REG: *const u32 = 0x3FF4_20F8 as *const u32;

    const GPIO_ENABLE_W1TS_REG: *mut u32 = 0x3FF4_4024 as *mut u32;
    const GPIO_FUNC16_OUT_SEL_CFG_REG: *mut u32 = 0x3FF4_4570 as *mut u32;
    const GPIO_FUNC17_OUT_SEL_CFG_REG: *mut u32 = 0x3FF4_4574 as *mut u32;
    const IO_MUX_GPIO16_REG: *mut u32 = 0x3FF4_904C as *mut u32;
    const IO_MUX_GPIO17_REG: *mut u32 = 0x3FF4_9050 as *mut u32;

    const SPICLK_OUT_IDX: u32 = 0;
    const SPICS1_OUT_IDX: u32 = 6;
    const SPI_USR: u32 = 1u32 << 18;

    // SPI_CTRL_REG bits
    const SPI_FREAD_DUAL: u32 = 1u32 << 14;
    const SPI_FREAD_QUAD: u32 = 1u32 << 20;
    const SPI_WP_REG: u32 = 1u32 << 21;
    const SPI_FREAD_DIO: u32 = 1u32 << 23;
    const SPI_FREAD_QIO: u32 = 1u32 << 24;
    const SPI_FREAD_MODE_MASK: u32 =
        SPI_FREAD_DUAL | SPI_FREAD_QUAD | SPI_FREAD_DIO | SPI_FREAD_QIO;

    // SPI_USER_REG bits
    const SPI_CS_HOLD: u32 = 1u32 << 4;
    const SPI_CS_SETUP: u32 = 1u32 << 5;
    const SPI_FWRITE_QIO: u32 = 1u32 << 15;
    const SPI_USR_MOSI: u32 = 1u32 << 27;
    const SPI_USR_ADDR: u32 = 1u32 << 30;

    // Require single-core execution, parked Core 1, or active halt guard
    // (ESP32 DPORT Errata 3.10 + `M-083`).
    if CORE1_ACTIVE.load(Ordering::Acquire)
        && !CORE1_PAUSE_STATE.is_acknowledged()
        && !HALT_IN_PROGRESS.load(Ordering::Acquire)
    {
        return false;
    }

    // JUSTIFICATION: Hardware SPI1 peripheral registers for PSRAM QPI command.
    // SAFETY: Disables interrupts and SPI0 cache during SPI1 bus transaction,
    // aborts cleanly on busy timeout, and restores saved registers and PS.
    unsafe {
        let saved_ps: u32;
        core::arch::asm!("rsil {0}, 15", out(reg) saved_ps);

        let Some(cache_was_enabled) = suspend_pro_spi_cache() else {
            core::arch::asm!("wsr.ps {0}; rsync", in(reg) saved_ps);
            return false;
        };

        let mut spin = 0u32;
        while ((core::ptr::read_volatile(SPI0_EXT2_REG) & 0x7) != 0
            || (core::ptr::read_volatile(SPI1_EXT2_REG) & 0x7) != 0
            || (core::ptr::read_volatile(SPI1_CMD_REG) & SPI_USR) != 0)
            && spin < 100_000
        {
            spin = spin.wrapping_add(1);
        }
        if spin >= 100_000 {
            resume_pro_spi_cache(cache_was_enabled);
            core::arch::asm!("wsr.ps {0}; rsync", in(reg) saved_ps);
            return false;
        }

        let saved_host_inf = core::ptr::read_volatile(DPORT_HOST_INF_SEL_REG);
        let saved_gpio_en = esp_hal::peripherals::GPIO::regs().enable().read().bits();
        let saved_spi0_pin = core::ptr::read_volatile(SPI0_PIN_REG);
        let saved_clock = core::ptr::read_volatile(SPI1_CLOCK_REG);
        let saved_user = core::ptr::read_volatile(SPI1_USER_REG);
        let saved_user1 = core::ptr::read_volatile(SPI1_USER1_REG);
        let saved_user2 = core::ptr::read_volatile(SPI1_USER2_REG);
        let saved_mosi_dlen = core::ptr::read_volatile(SPI1_MOSI_DLEN_REG);
        let saved_miso_dlen = core::ptr::read_volatile(SPI1_MISO_DLEN_REG);
        let saved_w0 = core::ptr::read_volatile(SPI1_W0_REG);
        let saved_pin = core::ptr::read_volatile(SPI1_PIN_REG);
        let saved_ctrl = core::ptr::read_volatile(SPI1_CTRL_REG);
        let saved_addr = core::ptr::read_volatile(SPI1_ADDR_REG);
        let saved_outsel16 = core::ptr::read_volatile(GPIO_FUNC16_OUT_SEL_CFG_REG);
        let saved_iomux16 = core::ptr::read_volatile(IO_MUX_GPIO16_REG);
        let saved_outsel17 = core::ptr::read_volatile(GPIO_FUNC17_OUT_SEL_CFG_REG);
        let saved_iomux17 = core::ptr::read_volatile(IO_MUX_GPIO17_REG);

        if (saved_clock & (1u32 << 31)) != 0 {
            core::ptr::write_volatile(SPI1_CLOCK_REG, 0x0000_1001);
        }

        // Temporarily disable CS1 on SPI0 (SPI_CS1_DIS = 1 << 1) before
        // routing GPIO 16 to SPI1 SPICS1_OUT_IDX (6)
        core::ptr::write_volatile(SPI0_PIN_REG, saved_spi0_pin | (1u32 << 1));

        // Route GPIO 16 -> SPICS1_OUT_IDX (6) with pull-up (0x2B00)
        // and GPIO 17 -> SPICLK_OUT_IDX (0)
        core::ptr::write_volatile(GPIO_FUNC16_OUT_SEL_CFG_REG, SPICS1_OUT_IDX);
        core::ptr::write_volatile(IO_MUX_GPIO16_REG, 0x2B00);
        core::ptr::write_volatile(GPIO_FUNC17_OUT_SEL_CFG_REG, SPICLK_OUT_IDX);
        core::ptr::write_volatile(IO_MUX_GPIO17_REG, 0x2800);
        core::ptr::write_volatile(GPIO_ENABLE_W1TS_REG, (1u32 << 16) | (1u32 << 17));

        // Select CS1 (bit 1 = 0) and disable CS0 (bit 0 = 1) on SPI1
        core::ptr::write_volatile(SPI1_PIN_REG, (saved_pin | 1u32) & !(1u32 << 1));

        if qpi_mode {
            // Matches PSRAM_CLK_MODE_NORM 8-bit command transmission:
            // 8-bit cmd_byte payload in SPI1_W0_REG via USR_MOSI +
            // FWRITE_QIO (2 QPI clocks).
            core::ptr::write_volatile(
                SPI1_CTRL_REG,
                (saved_ctrl & !SPI_FREAD_MODE_MASK) | SPI_FREAD_QIO | SPI_WP_REG,
            );
            core::ptr::write_volatile(SPI1_USER1_REG, 0);
            core::ptr::write_volatile(SPI1_USER2_REG, 0);
            core::ptr::write_volatile(SPI1_W0_REG, cmd_byte as u32);
            core::ptr::write_volatile(SPI1_MOSI_DLEN_REG, 7u32);
            core::ptr::write_volatile(SPI1_MISO_DLEN_REG, 0);
            core::ptr::write_volatile(
                SPI1_USER_REG,
                SPI_USR_MOSI | SPI_FWRITE_QIO | SPI_CS_SETUP | SPI_CS_HOLD,
            );
        } else {
            // Matches esp_psram_impl_quad.c:497-535:
            // 8-bit 0x35 command in SPI1_ADDR_REG[31:24] via USR_ADDR (1-bit).
            core::ptr::write_volatile(
                SPI1_CTRL_REG,
                (saved_ctrl & !SPI_FREAD_MODE_MASK) | SPI_WP_REG,
            );
            core::ptr::write_volatile(SPI1_USER2_REG, 0);
            core::ptr::write_volatile(SPI1_MOSI_DLEN_REG, 0);
            core::ptr::write_volatile(SPI1_MISO_DLEN_REG, 0);
            core::ptr::write_volatile(SPI1_ADDR_REG, (cmd_byte as u32) << 24);
            core::ptr::write_volatile(SPI1_USER1_REG, (7u32 & 0x3F) << 26);
            core::ptr::write_volatile(SPI1_USER_REG, SPI_USR_ADDR | SPI_CS_SETUP | SPI_CS_HOLD);
        }

        let mut wait0 = 0u32;
        while (core::ptr::read_volatile(SPI0_EXT2_REG) & 0x7) != 0 && wait0 < 100_000 {
            wait0 = wait0.wrapping_add(1);
        }

        let completed = if wait0 < 100_000 {
            core::ptr::write_volatile(DPORT_HOST_INF_SEL_REG, saved_host_inf | (1u32 << 14));
            core::ptr::write_volatile(SPI1_CMD_REG, SPI_USR);

            let mut wait1 = 0u32;
            while ((core::ptr::read_volatile(SPI1_CMD_REG) & SPI_USR) != 0
                || (core::ptr::read_volatile(SPI1_EXT2_REG) & 0x7) != 0)
                && wait1 < 100_000
            {
                wait1 = wait1.wrapping_add(1);
            }

            core::ptr::write_volatile(DPORT_HOST_INF_SEL_REG, saved_host_inf);
            wait1 < 100_000
        } else {
            false
        };

        core::ptr::write_volatile(SPI1_CTRL_REG, saved_ctrl);
        core::ptr::write_volatile(SPI1_CLOCK_REG, saved_clock);
        core::ptr::write_volatile(SPI1_USER_REG, saved_user);
        core::ptr::write_volatile(SPI1_USER1_REG, saved_user1);
        core::ptr::write_volatile(SPI1_USER2_REG, saved_user2);
        core::ptr::write_volatile(SPI1_MOSI_DLEN_REG, saved_mosi_dlen);
        core::ptr::write_volatile(SPI1_MISO_DLEN_REG, saved_miso_dlen);
        core::ptr::write_volatile(SPI1_W0_REG, saved_w0);
        // Enforce CS1_DIS = 1 (bit 1) and CS0_DIS = 0 (bit 0) on restore.
        core::ptr::write_volatile(SPI1_PIN_REG, (saved_pin | (1u32 << 1)) & !1u32);
        core::ptr::write_volatile(SPI1_ADDR_REG, saved_addr);
        core::ptr::write_volatile(GPIO_FUNC16_OUT_SEL_CFG_REG, saved_outsel16);
        core::ptr::write_volatile(IO_MUX_GPIO16_REG, saved_iomux16);
        core::ptr::write_volatile(GPIO_FUNC17_OUT_SEL_CFG_REG, saved_outsel17);
        core::ptr::write_volatile(IO_MUX_GPIO17_REG, saved_iomux17);
        restore_gpio16_17_enable(saved_gpio_en);
        core::ptr::write_volatile(SPI0_PIN_REG, saved_spi0_pin);

        resume_pro_spi_cache(cache_was_enabled);
        core::arch::asm!("wsr.ps {0}; rsync", in(reg) saved_ps);
        completed
    }
}

/// Issues a 1-bit SPI `0x9F` (`PSRAM_DEVICE_ID`) dummy read over `SPI1`
/// (`esp_psram_impl_quad.c:467-495, 983-988`), returning `true` on completion.
#[cfg(target_arch = "xtensa")]
#[esp_hal::ram]
fn psram_spi1_dummy_read_id() -> bool {
    const DPORT_HOST_INF_SEL_REG: *mut u32 = 0x3FF0_00BC as *mut u32;
    const SPI0_PIN_REG: *mut u32 = 0x3FF4_3034 as *mut u32;
    const SPI0_EXT2_REG: *const u32 = 0x3FF4_30F8 as *const u32;
    const SPI1_CMD_REG: *mut u32 = 0x3FF4_2000 as *mut u32;
    const SPI1_ADDR_REG: *mut u32 = 0x3FF4_2004 as *mut u32;
    const SPI1_CTRL_REG: *mut u32 = 0x3FF4_2008 as *mut u32;
    const SPI1_CLOCK_REG: *mut u32 = 0x3FF4_2018 as *mut u32;
    const SPI1_USER_REG: *mut u32 = 0x3FF4_201C as *mut u32;
    const SPI1_USER1_REG: *mut u32 = 0x3FF4_2020 as *mut u32;
    const SPI1_USER2_REG: *mut u32 = 0x3FF4_2024 as *mut u32;
    const SPI1_MOSI_DLEN_REG: *mut u32 = 0x3FF4_2028 as *mut u32;
    const SPI1_MISO_DLEN_REG: *mut u32 = 0x3FF4_202C as *mut u32;
    const SPI1_PIN_REG: *mut u32 = 0x3FF4_2034 as *mut u32;
    const SPI1_W0_REG: *mut u32 = 0x3FF4_2080 as *mut u32;
    const SPI1_EXT2_REG: *const u32 = 0x3FF4_20F8 as *const u32;

    const GPIO_ENABLE_W1TS_REG: *mut u32 = 0x3FF4_4024 as *mut u32;
    const GPIO_FUNC16_OUT_SEL_CFG_REG: *mut u32 = 0x3FF4_4570 as *mut u32;
    const GPIO_FUNC17_OUT_SEL_CFG_REG: *mut u32 = 0x3FF4_4574 as *mut u32;
    const IO_MUX_GPIO16_REG: *mut u32 = 0x3FF4_904C as *mut u32;
    const IO_MUX_GPIO17_REG: *mut u32 = 0x3FF4_9050 as *mut u32;

    const SPICLK_OUT_IDX: u32 = 0;
    const SPICS1_OUT_IDX: u32 = 6;
    const SPI_USR: u32 = 1u32 << 18;

    const SPI_FREAD_DUAL: u32 = 1u32 << 14;
    const SPI_FREAD_QUAD: u32 = 1u32 << 20;
    const SPI_WP_REG: u32 = 1u32 << 21;
    const SPI_FREAD_DIO: u32 = 1u32 << 23;
    const SPI_FREAD_QIO: u32 = 1u32 << 24;
    const SPI_FREAD_MODE_MASK: u32 =
        SPI_FREAD_DUAL | SPI_FREAD_QUAD | SPI_FREAD_DIO | SPI_FREAD_QIO;

    const SPI_CS_HOLD: u32 = 1u32 << 4;
    const SPI_CS_SETUP: u32 = 1u32 << 5;
    const SPI_USR_MISO: u32 = 1u32 << 28;
    const SPI_USR_ADDR: u32 = 1u32 << 30;

    if CORE1_ACTIVE.load(Ordering::Acquire)
        && !CORE1_PAUSE_STATE.is_acknowledged()
        && !HALT_IN_PROGRESS.load(Ordering::Acquire)
    {
        return false;
    }

    // JUSTIFICATION: Hardware SPI1 peripheral registers for PSRAM 0x9F ID read.
    // SAFETY: Disables interrupts and SPI0 cache during SPI1 bus transaction,
    // aborts cleanly on busy timeout, and restores saved registers and PS.
    unsafe {
        let saved_ps: u32;
        core::arch::asm!("rsil {0}, 15", out(reg) saved_ps);

        let Some(cache_was_enabled) = suspend_pro_spi_cache() else {
            core::arch::asm!("wsr.ps {0}; rsync", in(reg) saved_ps);
            return false;
        };

        let mut spin = 0u32;
        while ((core::ptr::read_volatile(SPI0_EXT2_REG) & 0x7) != 0
            || (core::ptr::read_volatile(SPI1_EXT2_REG) & 0x7) != 0
            || (core::ptr::read_volatile(SPI1_CMD_REG) & SPI_USR) != 0)
            && spin < 100_000
        {
            spin = spin.wrapping_add(1);
        }
        if spin >= 100_000 {
            resume_pro_spi_cache(cache_was_enabled);
            core::arch::asm!("wsr.ps {0}; rsync", in(reg) saved_ps);
            return false;
        }

        let saved_host_inf = core::ptr::read_volatile(DPORT_HOST_INF_SEL_REG);
        let saved_gpio_en = esp_hal::peripherals::GPIO::regs().enable().read().bits();
        let saved_spi0_pin = core::ptr::read_volatile(SPI0_PIN_REG);
        let saved_clock = core::ptr::read_volatile(SPI1_CLOCK_REG);
        let saved_user = core::ptr::read_volatile(SPI1_USER_REG);
        let saved_user1 = core::ptr::read_volatile(SPI1_USER1_REG);
        let saved_user2 = core::ptr::read_volatile(SPI1_USER2_REG);
        let saved_mosi_dlen = core::ptr::read_volatile(SPI1_MOSI_DLEN_REG);
        let saved_miso_dlen = core::ptr::read_volatile(SPI1_MISO_DLEN_REG);
        let saved_w0 = core::ptr::read_volatile(SPI1_W0_REG);
        let saved_w1 = core::ptr::read_volatile(SPI1_W0_REG.wrapping_add(1));
        let saved_pin = core::ptr::read_volatile(SPI1_PIN_REG);
        let saved_ctrl = core::ptr::read_volatile(SPI1_CTRL_REG);
        let saved_addr = core::ptr::read_volatile(SPI1_ADDR_REG);
        let saved_outsel16 = core::ptr::read_volatile(GPIO_FUNC16_OUT_SEL_CFG_REG);
        let saved_iomux16 = core::ptr::read_volatile(IO_MUX_GPIO16_REG);
        let saved_outsel17 = core::ptr::read_volatile(GPIO_FUNC17_OUT_SEL_CFG_REG);
        let saved_iomux17 = core::ptr::read_volatile(IO_MUX_GPIO17_REG);

        if (saved_clock & (1u32 << 31)) != 0 {
            core::ptr::write_volatile(SPI1_CLOCK_REG, 0x0000_1001);
        }

        core::ptr::write_volatile(SPI0_PIN_REG, saved_spi0_pin | (1u32 << 1));

        core::ptr::write_volatile(GPIO_FUNC16_OUT_SEL_CFG_REG, SPICS1_OUT_IDX);
        core::ptr::write_volatile(IO_MUX_GPIO16_REG, 0x2B00);
        core::ptr::write_volatile(GPIO_FUNC17_OUT_SEL_CFG_REG, SPICLK_OUT_IDX);
        core::ptr::write_volatile(IO_MUX_GPIO17_REG, 0x2800);
        core::ptr::write_volatile(GPIO_ENABLE_W1TS_REG, (1u32 << 16) | (1u32 << 17));

        core::ptr::write_volatile(SPI1_PIN_REG, (saved_pin | 1u32) & !(1u32 << 1));

        core::ptr::write_volatile(
            SPI1_CTRL_REG,
            (saved_ctrl & !SPI_FREAD_MODE_MASK) | SPI_WP_REG,
        );
        core::ptr::write_volatile(SPI1_USER2_REG, 0);
        core::ptr::write_volatile(SPI1_ADDR_REG, 0x9Fu32 << 24);
        core::ptr::write_volatile(SPI1_USER1_REG, (31u32 & 0x3F) << 26);
        core::ptr::write_volatile(SPI1_MOSI_DLEN_REG, 0);
        core::ptr::write_volatile(SPI1_MISO_DLEN_REG, 63);
        core::ptr::write_volatile(
            SPI1_USER_REG,
            SPI_USR_ADDR | SPI_USR_MISO | SPI_CS_SETUP | SPI_CS_HOLD,
        );

        let mut wait0 = 0u32;
        while (core::ptr::read_volatile(SPI0_EXT2_REG) & 0x7) != 0 && wait0 < 100_000 {
            wait0 = wait0.wrapping_add(1);
        }

        let completed = if wait0 < 100_000 {
            core::ptr::write_volatile(DPORT_HOST_INF_SEL_REG, saved_host_inf | (1u32 << 14));
            core::ptr::write_volatile(SPI1_CMD_REG, SPI_USR);

            let mut wait1 = 0u32;
            while ((core::ptr::read_volatile(SPI1_CMD_REG) & SPI_USR) != 0
                || (core::ptr::read_volatile(SPI1_EXT2_REG) & 0x7) != 0)
                && wait1 < 100_000
            {
                wait1 = wait1.wrapping_add(1);
            }

            core::ptr::write_volatile(DPORT_HOST_INF_SEL_REG, saved_host_inf);
            wait1 < 100_000
        } else {
            false
        };

        core::ptr::write_volatile(SPI1_CTRL_REG, saved_ctrl);
        core::ptr::write_volatile(SPI1_CLOCK_REG, saved_clock);
        core::ptr::write_volatile(SPI1_USER_REG, saved_user);
        core::ptr::write_volatile(SPI1_USER1_REG, saved_user1);
        core::ptr::write_volatile(SPI1_USER2_REG, saved_user2);
        core::ptr::write_volatile(SPI1_MOSI_DLEN_REG, saved_mosi_dlen);
        core::ptr::write_volatile(SPI1_MISO_DLEN_REG, saved_miso_dlen);
        core::ptr::write_volatile(SPI1_W0_REG, saved_w0);
        core::ptr::write_volatile(SPI1_W0_REG.wrapping_add(1), saved_w1);
        core::ptr::write_volatile(SPI1_PIN_REG, (saved_pin | (1u32 << 1)) & !1u32);
        core::ptr::write_volatile(SPI1_ADDR_REG, saved_addr);
        core::ptr::write_volatile(GPIO_FUNC16_OUT_SEL_CFG_REG, saved_outsel16);
        core::ptr::write_volatile(IO_MUX_GPIO16_REG, saved_iomux16);
        core::ptr::write_volatile(GPIO_FUNC17_OUT_SEL_CFG_REG, saved_outsel17);
        core::ptr::write_volatile(IO_MUX_GPIO17_REG, saved_iomux17);
        restore_gpio16_17_enable(saved_gpio_en);
        core::ptr::write_volatile(SPI0_PIN_REG, saved_spi0_pin);

        resume_pro_spi_cache(cache_was_enabled);
        core::arch::asm!("wsr.ps {0}; rsync", in(reg) saved_ps);
        completed
    }
}

/// Atomically exits PSRAM QPI mode (`0xF5`) and holds PSRAM CS# high with
/// interrupts masked and SPI0 CS1 permanently disabled until reset (`M-022`).
#[cfg(target_arch = "xtensa")]
#[esp_hal::ram]
fn release_psram_cs_and_exit_qpi() {
    const SPI0_PIN_REG: *mut u32 = 0x3FF4_3034 as *mut u32;
    // JUSTIFICATION: Mask IRQs, suspend SPI0 cache, and keep SPI0 CS1 disabled
    // across `0xF5` QPI exit and GPIO16 CS# park without unmasking before reset.
    // SAFETY: Caller has halted/stalled the peer core and never returns to
    // flash-resident code after exiting QPI mode.
    unsafe {
        core::arch::asm!("rsil {0}, 15", out(reg) _);
        let _ = suspend_pro_spi_cache();
        let pin = core::ptr::read_volatile(SPI0_PIN_REG);
        core::ptr::write_volatile(SPI0_PIN_REG, pin | (1u32 << 1));
    }
    let _ = psram_spi1_cmd(true, 0xF5);
    hold_psram_cs_high_safe();
}

/// Ensures external PSRAM enters 4-bit QPI mode cleanly after `Psram::new()`,
/// keeping IRQs masked, SPI0 cache suspended, and SPI0 CS1 disabled across all
/// four SPI1 transactions and final GPIO16 `0x2B00` mux setup (`M-022`,
/// `M-083`, `M-085`).
#[cfg(target_arch = "xtensa")]
#[esp_hal::ram]
fn ensure_psram_qpi_mode_spi1() -> bool {
    const SPI0_PIN_REG: *mut u32 = 0x3FF4_3034 as *mut u32;
    const GPIO_ENABLE_W1TS_REG: *mut u32 = 0x3FF4_4024 as *mut u32;
    const GPIO_FUNC16_OUT_SEL_CFG_REG: *mut u32 = 0x3FF4_4570 as *mut u32;
    const IO_MUX_GPIO16_REG: *mut u32 = 0x3FF4_904C as *mut u32;
    const SPICS1_OUT_IDX: u32 = 6;
    // MCU_SEL=2 (GPIO matrix), FUN_DRV=2, FUN_IE=1, FUN_WPU=1, FUN_WPD=0.
    const IO_MUX_GPIO16_CS1_WPU: u32 = 0x2B00;

    // JUSTIFICATION: Hold IRQs masked, SPI0 cache suspended, and SPI0 CS1
    // disabled across all 4 PSRAM QPI transition commands and final mux write.
    // SAFETY: Executed from IRAM during single-core boot; all saved states are
    // restored before returning.
    unsafe {
        let saved_ps: u32;
        core::arch::asm!("rsil {0}, 15", out(reg) saved_ps);

        let Some(cache_was_enabled) = suspend_pro_spi_cache() else {
            core::arch::asm!("wsr.ps {0}; rsync", in(reg) saved_ps);
            return false;
        };
        let outer_spi0_pin = core::ptr::read_volatile(SPI0_PIN_REG);
        core::ptr::write_volatile(SPI0_PIN_REG, outer_spi0_pin | (1u32 << 1));

        let ok = psram_spi1_cmd(true, 0xF5)
            && psram_spi1_dummy_read_id()
            && psram_spi1_dummy_read_id()
            && psram_spi1_cmd(false, 0x35);

        core::ptr::write_volatile(GPIO_FUNC16_OUT_SEL_CFG_REG, SPICS1_OUT_IDX);
        core::ptr::write_volatile(IO_MUX_GPIO16_REG, IO_MUX_GPIO16_CS1_WPU);
        core::ptr::write_volatile(GPIO_ENABLE_W1TS_REG, (1u32 << 16) | (1u32 << 17));
        core::ptr::write_volatile(SPI0_PIN_REG, outer_spi0_pin);

        resume_pro_spi_cache(cache_was_enabled);
        core::arch::asm!("wsr.ps {0}; rsync", in(reg) saved_ps);
        ok
    }
}

/// Hardware-stalls the peer Xtensa CPU core via `RTC_CNTL` SW stall registers
/// (`M-020` / `C3-004`) so PSRAM QPI exit and reset never race with a running
/// peer core regardless of which CPU entered halt.
#[cfg(target_arch = "xtensa")]
#[esp_hal::ram]
fn stall_peer_cpu_hw() {
    let lpwr = esp_hal::peripherals::LPWR::regs();
    match Cpu::current() {
        Cpu::ProCpu => {
            lpwr.options0().modify(|_, w| {
                // JUSTIFICATION: Hardware-stall APP_CPU (Core 1) C0 field.
                // SAFETY: ESP32 TRM §31.3.13 stall sequence (c0=0x2) affects
                // only APP_CPU prior to full system software reset.
                unsafe { w.sw_stall_appcpu_c0().bits(0x2) }
            });
            lpwr.sw_cpu_stall().modify(|_, w| {
                // JUSTIFICATION: Hardware-stall APP_CPU (Core 1) C1 field.
                // SAFETY: ESP32 TRM §31.3.13 stall sequence (c1=0x21) affects
                // only APP_CPU prior to full system software reset.
                unsafe { w.sw_stall_appcpu_c1().bits(0x21) }
            });
        }
        Cpu::AppCpu => {
            lpwr.options0().modify(|_, w| {
                // JUSTIFICATION: Hardware-stall PRO_CPU (Core 0) C0 field.
                // SAFETY: ESP32 TRM §31.3.13 stall sequence (c0=0x2) affects
                // only PRO_CPU prior to full system software reset.
                unsafe { w.sw_stall_procpu_c0().bits(0x2) }
            });
            lpwr.sw_cpu_stall().modify(|_, w| {
                // JUSTIFICATION: Hardware-stall PRO_CPU (Core 0) C1 field.
                // SAFETY: ESP32 TRM §31.3.13 stall sequence (c1=0x21) affects
                // only PRO_CPU prior to full system software reset.
                unsafe { w.sw_stall_procpu_c1().bits(0x21) }
            });
        }
    }
    for _ in 0..256u32 {
        core::hint::spin_loop();
    }
}

#[cfg(target_arch = "xtensa")]
#[esp_hal::ram]
fn quiesce_psram_and_software_reset() -> ! {
    // JUSTIFICATION: Mask interrupts immediately at level 15 before single-entry
    // halt claim so no ISR can run during PSRAM quiesce or reset (`M-022`).
    // SAFETY: Inline assembly modifies only processor interrupt priority.
    unsafe {
        core::arch::asm!("rsil {0}, 15", out(reg) _);
    }

    // Single-entry atomic halt guard (`M-020` / `C3-004`): if the peer core
    // already claimed halt, spin quietly in IRAM with IRQs masked.
    if HALT_IN_PROGRESS.swap(true, Ordering::AcqRel) {
        loop {
            core::hint::spin_loop();
        }
    }

    // Symmetrically quiesce or hardware-stall the peer CPU before touching
    // I2S0 or PSRAM QPI state (`M-020`).
    match Cpu::current() {
        Cpu::ProCpu => {
            if CORE1_ACTIVE.load(Ordering::Acquire) && !pause_core1_camera_producer() {
                stall_peer_cpu_hw();
            }
        }
        Cpu::AppCpu => {
            stall_peer_cpu_hw();
        }
    }

    // JUSTIFICATION: Halt I2S0 DMA engine immediately before PSRAM pin release.
    // SAFETY:
    // 1. Alignment & Non-null: Direct MMIO register write via validated HAL.
    // 2. Layout: Target I2S0 peripheral registers exist on ESP32 silicon.
    // 3. Provenance: MMIO base address is mapped and valid for SoC lifecycle.
    // 4. Aliasing: Peer core is parked or stalled; exclusive hardware access.
    // 5. Volatile/Atomics: Peripheral registers are volatile MMIO.
    // 6. Unwind safety: C-ABI HAL function does not unwind or panic.
    unsafe {
        esp32_cam_ll::emergency_stop_i2s0_hw();
    }
    release_psram_cs_and_exit_qpi();
    extern "C" {
        fn software_reset() -> !;
    }
    // JUSTIFICATION: Invoke ESP32 mask ROM `software_reset` (`0x4000_824C`)
    // directly so reset never calls flash-resident IROM helpers
    // (`request_uart0_sclk`) while SPI0 flash cache is disabled.
    // SAFETY:
    // 1. Preconditions: Interrupts are masked (`rsil 15`), peer core is
    //    parked/stalled, I2S0 DMA is halted, and PSRAM QPI is exited.
    // 2. Alignment & Layout: `software_reset` resolves via `esp32.rom.ld`
    //    (`PROVIDE(software_reset = 0x4000824c)`) with C calling convention.
    // 3. Provenance & Lifetime: Mask ROM routine is permanently mapped.
    // 4. Aliasing: No Rust references cross the FFI boundary.
    // 5. Volatile/Atomics: Triggers immediate SoC digital system reset.
    // 6. Panic Safety: Diverges (`-> !`) and never returns or unwinds.
    unsafe { software_reset() }
}

#[cfg(target_arch = "xtensa")]
#[esp_hal::ram]
#[no_mangle]
pub extern "C" fn custom_halt() -> ! {
    quiesce_psram_and_software_reset()
}

/// Maximum Wi-Fi transmit power in quarter-dBm units (78 qdBm = 19.5 dBm,
/// ~89 mW).
///
/// Sets the ESP32 Wi-Fi PHY transmit power to 78 qdBm (19.5 dBm), providing
/// optimal link budget and packet throughput for MJPEG streaming under
/// noisy RF conditions.
#[cfg(target_arch = "xtensa")]
pub const WIFI_MAX_TX_POWER_QDBM: i8 = 78;

#[cfg(target_arch = "xtensa")]
#[derive(Debug, Clone, Copy)]
struct StaConnectedSummary {
    bssid: [u8; 6],
    channel: u8,
    aid: u16,
}

/// Builds the smoltcp DHCP retry settings for a client that has waited
/// `waited_ms` for a lease.
#[cfg(target_arch = "xtensa")]
fn dhcp_retry_config(waited_ms: u64) -> smoltcp::socket::dhcpv4::RetryConfig {
    let (discover_ms, request_ms) = klipper_cam_fw::dhcp_retry::dhcp_retry_ms(waited_ms);
    let mut config = smoltcp::socket::dhcpv4::RetryConfig::default();
    config.discover_timeout = smoltcp::time::Duration::from_millis(discover_ms);
    config.initial_request_timeout = smoltcp::time::Duration::from_millis(request_ms);
    config
}

/// Prints one `[WIFI] Candidate` line per BSSID recorded in `tracker`.
///
/// `passes` is the number of scan passes fed into `tracker`, printed as the
/// denominator of the `seen=` hit count.
#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn log_ap_candidates(tracker: &klipper_cam_fw::ApTracker, passes: u8) {
    let max_hits = tracker.max_hits();
    for c in tracker.candidates() {
        let b = c.bssid();
        print_kcam_args(format_args!(
            concat!(
                "[WIFI] Candidate ",
                "bssid={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} ",
                "ch={} eff={}dBm avg={}dBm max={}dBm seen={}/{}"
            ),
            b[0],
            b[1],
            b[2],
            b[3],
            b[4],
            b[5],
            c.channel(),
            c.effective_rssi(max_hits),
            c.rssi_avg(),
            c.rssi_max(),
            c.hits(),
            passes
        ));
    }
}

/// Incremental 1-channel-per-tick roam scan state machine.
///
/// Spreads the 2.4 GHz channel sweep across main-loop iterations with at least
/// [`ROAM_HOME_GAP_MS`] on the home channel between channels so Port 81 MJPEG
/// streaming and Core 1 SPSC draining remain responsive.
#[cfg(target_arch = "xtensa")]
struct IncrementalRoamScan {
    active: bool,
    next_ch: u8,
    last_ch_done_ms: u64,
    start_bssid: [u8; 6],
    trigger: klipper_cam_fw::RoamTrigger,
    count: usize,
    out: [esp32_cam_wifi_mac::RoamScanEntry; esp32_cam_wifi_mac::MAX_DISCOVERED_NETWORKS],
}

#[cfg(target_arch = "xtensa")]
impl IncrementalRoamScan {
    const fn new() -> Self {
        Self {
            active: false,
            next_ch: 1,
            last_ch_done_ms: 0,
            start_bssid: [0; 6],
            trigger: klipper_cam_fw::RoamTrigger::WeakSignal,
            count: 0,
            out: [esp32_cam_wifi_mac::RoamScanEntry::empty();
                esp32_cam_wifi_mac::MAX_DISCOVERED_NETWORKS],
        }
    }

    fn start(&mut self, now_ms: u64, current_bssid: [u8; 6], trigger: klipper_cam_fw::RoamTrigger) {
        for slot in self.out.iter_mut() {
            *slot = esp32_cam_wifi_mac::RoamScanEntry::empty();
        }
        self.active = true;
        self.next_ch = 1;
        // Allow channel 1 to start immediately on the next loop pass.
        self.last_ch_done_ms = now_ms.saturating_sub(ROAM_HOME_GAP_MS);
        self.start_bssid = current_bssid;
        self.trigger = trigger;
        self.count = 0;
    }

    fn cancel(&mut self) {
        self.active = false;
    }

    fn finish_decision(
        &mut self,
        current_ch: u8,
        current_rssi: i8,
    ) -> klipper_cam_fw::RoamDecision {
        use klipper_cam_fw::{roam_decision, roam_tracker};

        self.active = false;
        let scanned = self.out.iter().take(self.count);
        let tracker = roam_tracker(
            self.start_bssid,
            current_ch,
            current_rssi,
            scanned.map(|entry| (entry.bssid, entry.channel, entry.rssi)),
        );
        log_ap_candidates(&tracker, 1);
        roam_decision(
            self.start_bssid,
            current_rssi,
            &tracker,
            self.trigger.hysteresis_db(),
        )
    }
}

/// Re-associates with `target`: disconnect, BSSID-locked `StaConnectConfig`,
/// and bounded `poll()` loop (10 s).
///
/// On failure the unlocked base `StaConnectConfig` is restored so the regular
/// reconnect path in the server loop can recover the link.
#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn roam_to_candidate(
    net_device: &mut FwWifiDriver,
    ssid_str: &str,
    pass_str: &str,
    target: &klipper_cam_fw::ApCandidate,
    mut drain_spsc: impl FnMut(),
) -> Option<StaConnectedSummary> {
    use esp_hal::delay::Delay;

    let delay = Delay::new();
    let _ = net_device.disconnect(3, now_millis());
    phy_set_max_tx_power_qdbm(WIFI_MAX_TX_POWER_QDBM);
    let locked_cfg = build_sta_config(ssid_str, pass_str, Some(target.bssid()));
    if net_device.connect(locked_cfg, now_millis()).is_err() {
        write_kcam_line("[ROAM] connect(locked) rejected; restoring base config");
        let _ = net_device.connect(build_sta_config(ssid_str, pass_str, None), now_millis());
        return None;
    }
    let start_ms = now_millis();
    loop {
        feed_rtc_wdt();
        drain_spsc();
        let cur_ms = now_millis();
        let _ = poll_net_device(net_device, cur_ms);
        if net_device.is_connected() {
            phy_set_max_tx_power_qdbm(WIFI_MAX_TX_POWER_QDBM);
            return Some(StaConnectedSummary {
                bssid: net_device.bssid().unwrap_or(target.bssid()),
                channel: net_device.channel(),
                aid: net_device.aid(),
            });
        }
        if matches!(net_device.state(), StaState::Idle) {
            write_kcam_line("[ROAM] connect stopped idle; restoring base config");
            let _ = net_device.connect(build_sta_config(ssid_str, pass_str, None), cur_ms);
            return None;
        }
        if cur_ms.saturating_sub(start_ms) >= 10_000 {
            write_kcam_line("[ROAM] connect timed out (10000 ms)");
            let _ = net_device.disconnect(3, cur_ms);
            let _ = net_device.connect(build_sta_config(ssid_str, pass_str, None), cur_ms);
            return None;
        }
        delay.delay_millis(2);
    }
}

/// Post-association steps shared by the reconnect and roam paths: mark the
/// STA connected, restore max TX power, arm static-IP ARP confirmation if IP
/// is not yet confirmed, and (once the IP is configured) send a gratuitous
/// ARP announce.
///
/// `announce_ip` is `Some((ip, gateway))` once the station IP is configured;
/// `None` skips the ARP announce.
#[cfg(target_arch = "xtensa")]
fn after_sta_associated(
    runtime: &mut FirmwareRuntime,
    static_ip_arp_pending: &mut bool,
    net_device: &mut FwWifiDriver,
    mac: [u8; 6],
    announce_ip: Option<([u8; 4], [u8; 4])>,
    is_static_mode: bool,
) {
    runtime.on_wifi_sta_connected();
    phy_set_max_tx_power_qdbm(WIFI_MAX_TX_POWER_QDBM);
    if let Some((ip, gw)) = announce_ip {
        if is_static_mode && !runtime.ip_confirmed {
            *static_ip_arp_pending = true;
        }
        runtime.wifi_state = klipper_cam_fw::WifiStaState::ConnectedGotIp {
            ip: Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]),
        };
        runtime.webservers_started = true;
        send_arp_announce(net_device, mac, ip, gw);
    }
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn connect_strongest_ap(
    net_device: &mut FwWifiDriver,
    ssid_str: &str,
    pass_str: &str,
    timeout_ms: u64,
) -> Result<StaConnectedSummary, (StaState, Option<StaError>, u64)> {
    use esp_hal::delay::Delay;
    use klipper_cam_fw::ApTracker;

    let wait_ms = timeout_ms.max(15_000);
    let delay = Delay::new();
    phy_set_max_tx_power_qdbm(WIFI_MAX_TX_POWER_QDBM);

    let mut prev_state = net_device.state();
    let sta_cfg = build_sta_config(ssid_str, pass_str, None);
    feed_rtc_wdt();
    if let Err(e) = net_device.warm_pmk_cache(&sta_cfg) {
        print_kcam_args(format_args!(
            "[WIFI] warm_pmk_cache('{}') error: {:?}",
            ssid_str, e
        ));
        return Err((prev_state, net_device.take_last_sta_error(), 0));
    }
    feed_rtc_wdt();
    if let Err(e) = net_device.connect(sta_cfg, now_millis()) {
        print_kcam_args(format_args!(
            "[WIFI] connect('{}') start error: {:?}",
            ssid_str, e
        ));
        return Err((net_device.state(), net_device.take_last_sta_error(), 0));
    }

    let start_ms = now_millis();
    let mut candidates_logged = false;
    let mut last_poll_err: Option<DriverError> = None;
    let mut last_sta_err: Option<StaError> = None;
    loop {
        feed_rtc_wdt();
        let cur_ms = now_millis();
        if let Err(e) = poll_net_device(net_device, cur_ms) {
            if last_poll_err != Some(e) {
                print_kcam_args(format_args!(
                    "[WIFI] poll error (+{}ms): {:?}",
                    cur_ms.saturating_sub(start_ms),
                    e
                ));
                last_poll_err = Some(e);
            }
        }
        if let Some(err) = net_device.take_last_sta_error() {
            if last_sta_err != Some(err) {
                print_kcam_args(format_args!(
                    "[WIFI] sta error (+{}ms): {:?}",
                    cur_ms.saturating_sub(start_ms),
                    err
                ));
                last_sta_err = Some(err);
            }
        }
        let cur_state = net_device.state();
        if cur_state != prev_state {
            print_kcam_args(format_args!(
                "[WIFI] state {:?} -> {:?} (+{}ms)",
                prev_state,
                cur_state,
                cur_ms.saturating_sub(start_ms)
            ));
            if prev_state == StaState::AuthWait && cur_state == StaState::Disconnected {
                let (rx_pop, rx_ctrl, rx_next, head_w0, eof_mask, non_bcn, tx_ok, malf) =
                    net_device.take_rx_diag_snapshot();
                print_kcam_args(format_args!(
                    concat!(
                        "[AUTH-TO] rx_pop={} malf={} rx_ctrl=0x{:08x} ",
                        "rx_next=0x{:08x} head_w0=0x{:08x} eof=0x{:02x} non_bcn={:?} tx_ok={}"
                    ),
                    rx_pop, malf, rx_ctrl, rx_next, head_w0, eof_mask, non_bcn, tx_ok
                ));
            }
            prev_state = cur_state;
        }
        if !candidates_logged
            && !net_device.scan_candidates().is_empty()
            && net_device.state() != StaState::Scanning
        {
            candidates_logged = true;
            let mut tracker = ApTracker::new();
            for (i, c) in net_device.scan_candidates().iter().enumerate() {
                tracker.record(c.bssid, c.channel, c.rssi);
                let b = c.bssid;
                print_kcam_args(format_args!(
                    concat!(
                        "[WIFI] Candidate ",
                        "bssid={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} ",
                        "ch={} avg={}dBm samples={}"
                    ),
                    b[0],
                    b[1],
                    b[2],
                    b[3],
                    b[4],
                    b[5],
                    c.channel,
                    c.rssi,
                    net_device.scan_candidate_samples(i)
                ));
            }
            if let Some(best) = tracker.best() {
                let target_bssid = best.bssid();
                print_kcam_args(format_args!(
                    concat!(
                        "[WIFI] Strongest '{}' AP: ch={} ",
                        "rssi={}dBm bssid={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}"
                    ),
                    ssid_str,
                    best.channel(),
                    best.rssi_avg(),
                    target_bssid[0],
                    target_bssid[1],
                    target_bssid[2],
                    target_bssid[3],
                    target_bssid[4],
                    target_bssid[5]
                ));
            }
        }
        if net_device.is_connected() {
            phy_set_max_tx_power_qdbm(WIFI_MAX_TX_POWER_QDBM);
            let fallback_bssid = net_device
                .scan_candidates()
                .first()
                .map_or([0; 6], |c| c.bssid);
            return Ok(StaConnectedSummary {
                bssid: net_device.bssid().unwrap_or(fallback_bssid),
                channel: net_device.channel(),
                aid: net_device.aid(),
            });
        }
        if matches!(net_device.state(), StaState::Idle) {
            let final_state = net_device.state();
            if let Some(err) = net_device.take_last_sta_error() {
                last_sta_err = Some(err);
            }
            let elapsed_ms = cur_ms.saturating_sub(start_ms);
            print_kcam_args(format_args!(
                "[WIFI] connect('{}') stopped idle (+{}ms, err={:?})",
                ssid_str, elapsed_ms, last_sta_err
            ));
            delay.delay_millis(200);
            return Err((final_state, last_sta_err, elapsed_ms));
        }
        if cur_ms.saturating_sub(start_ms) >= wait_ms {
            let final_state = net_device.state();
            if let Some(err) = net_device.take_last_sta_error() {
                last_sta_err = Some(err);
            }
            let elapsed_ms = cur_ms.saturating_sub(start_ms);
            print_kcam_args(format_args!(
                "[WIFI] connect('{}') timed out ({} ms) state={:?} err={:?}",
                ssid_str, wait_ms, final_state, last_sta_err
            ));
            let _ = net_device.disconnect(3, cur_ms);
            delay.delay_millis(200);
            return Err((final_state, last_sta_err, elapsed_ms));
        }
        delay.delay_millis(2);
    }
}

#[cfg(target_arch = "xtensa")]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn capture_live_hd_jpeg_with_diag(
    i2s_cam: &mut Esp32I2sCamera,
    camera: &mut CameraDriver<'static>,
    current_fs: FrameSize,
    mut poll_ctx: Option<&mut (
        &mut smoltcp::iface::Interface,
        &mut FwWifiDriver,
        &mut smoltcp::iface::SocketSet<'_>,
    )>,
) -> Result<usize, (u32, usize, u8, u8, u8, u32)> {
    const GPIO_IN_REG: *const u32 = 0x3FF4_403C as *const u32;
    let mut poll_net = || {
        if let Some((iface, net_device, sockets)) = poll_ctx.as_deref_mut() {
            poll_net_burst(iface, net_device, sockets);
        }
    };

    feed_rtc_wdt();
    let Some(mut dma_lease) = I2S_DMA_STORAGE.try_borrow() else {
        return Err((0, 0, 0, 0, 0, 0xDEAD));
    };
    let (desc_slice, dma_slice) = dma_lease.parts_mut();
    if build_circular_ring(desc_slice, dma_slice, 2048).is_err() {
        FW_STATS.inc_ring_build_failures();
        return Err((0, 0, 0, 0, 0, 0xDEAD));
    }

    let Ok(mut write_lease) = FRAME_POOL.try_acquire_write(AcquirePolicy::PreserveLatest) else {
        return Err((0, 0, 0, 0, 0, 0xDEAD));
    };
    let slot_cap = write_lease.capacity();
    let dma_cfg = esp32_cam_ll::DmaSizeConfig {
        dma_bytes_per_item: 4,
        dma_buffer_size: 32768,
        dma_half_buffer_size: 4096,
        dma_half_buffer_cnt: 8,
        dma_node_buffer_size: 2048,
        dma_node_cnt: 16,
        lines_per_node: 1,
        nodes_per_line: 1,
        lines_per_half_buffer: 1,
        image_size: slot_cap,
    };

    // WP-06: completed half-buffers are consumed only through the shared ll
    // drain (EOF position + owner write-back gate, poison, single-store
    // re-arm, ring-overrun detection).
    let Ok(mut drain) = esp32_cam_ll::HalfDrain::new(
        8,
        2048,
        i2s_cam.filter(),
        esp32_cam_ll::DrainGate::OwnerWriteback,
    ) else {
        return Err((0, 0, 0, 0, 0, 0xDEAD));
    };
    let mut chunk = [0u8; esp32_cam_ll::JPEG_UNPACKED_HALF_BUFFER_SIZE];

    let read_vsync = || -> bool {
        // JUSTIFICATION: Direct GPIO register read to sample camera VSYNC pin.
        // SAFETY: GPIO_IN_REG is a valid MMIO register address.
        ((unsafe { core::ptr::read_volatile(GPIO_IN_REG) } >> 25) & 1) != 0
    };

    // Service network once prior to VSYNC edge alignment so in-flight
    // packets are flushed
    poll_net();

    let first_desc_addr = (core::ptr::from_ref(&desc_slice[0]) as usize as u32) & 0x000F_FFFF;
    let mut eof_cnt = 0u32;
    let mut fb_len = 0usize;
    let mut last_int_raw = 0u32;
    let mut dma_failed = false;

    for sync_pass in 0..2u8 {
        feed_rtc_wdt();
        let mut spin = 0u32;
        if sync_pass == 0 {
            if read_vsync() {
                let active_wait_start_ms = now_millis();
                while read_vsync() && (now_millis().saturating_sub(active_wait_start_ms) < 110) {
                    spin = spin.wrapping_add(1);
                    if (spin & 0x3F) == 0 {
                        feed_rtc_wdt();
                        poll_net();
                    }
                }
            }
        } else {
            if build_circular_ring(desc_slice, dma_slice, 2048).is_err() {
                FW_STATS.inc_ring_build_failures();
                return Err((0, 0, 0, 0, 0, 0xDEAD));
            }
            let sync_start_ms = now_millis();
            while !read_vsync() && (now_millis().saturating_sub(sync_start_ms) < 100) {
                spin = spin.wrapping_add(1);
                if (spin & 0x3F) == 0 {
                    feed_rtc_wdt();
                    poll_net();
                }
            }
            let active_wait_start_ms = now_millis();
            while read_vsync() && (now_millis().saturating_sub(active_wait_start_ms) < 110) {
                spin = spin.wrapping_add(1);
                if (spin & 0x3F) == 0 {
                    feed_rtc_wdt();
                    poll_net();
                }
            }
        }

        // JUSTIFICATION: Starts I2S0 DMA on the static ring (WP-08 migration
        // entry point; this loop keeps its WP-06 drain over raw slices).
        // SAFETY:
        // 1. Alignment & Non-null: `first_desc_addr` is `I2S_DMA_DESC[0]`, a
        //    4-byte aligned static in internal DRAM.
        // 2. Layout: `build_circular_ring` linked 16 x 2048-byte nodes over
        //    the 4-byte aligned 32 KiB `I2S_DMA_BUF` in internal DRAM.
        // 3. Provenance: Both statics live for `'static`.
        // 4. Aliasing: While the DMA runs, the ring is touched only through
        //    the ll `HalfDrain`; every exit below calls `i2s_cam.stop()`.
        // 5. Synchronization: `start_raw` fences (`memw`) before `in_link`.
        // 6. Unwind safety: Bare-metal environment with panic = abort.
        if !unsafe { i2s_cam.start_raw(&dma_cfg, first_desc_addr) } {
            return Err((0, 0, 0, 0, 0, 0xDEAD));
        }
        drain.reset();

        eof_cnt = 0;
        fb_len = 0;
        dma_failed = false;
        let mut seen_vsync_high = false;
        let mut blank_spin = 0u32;
        let mut missed_soi_on_fast_pass = false;
        let dma_start_ms = now_millis();
        let mut last_eof_ms = dma_start_ms;

        {
            let write_slot = write_lease.as_mut_slice();

            'dma_loop: while now_millis().saturating_sub(dma_start_ms) < 210 {
                if read_vsync() {
                    seen_vsync_high = true;
                } else if !seen_vsync_high && eof_cnt == 0 {
                    blank_spin = blank_spin.wrapping_add(1);
                    if (blank_spin & 0x3F) == 0 {
                        feed_rtc_wdt();
                        poll_net();
                    }
                }

                // FW-CORE-02: consume only halves the DMA has finished.
                let mut slot_full = false;
                let mut missed_soi = false;
                let drained = drain.drain_ready_halves(
                    desc_slice,
                    dma_slice,
                    &mut i2s_cam.dma_status(),
                    &mut chunk,
                    |half: &[u8]| {
                        if fb_len + half.len() > write_slot.len() {
                            slot_full = true;
                            return core::ops::ControlFlow::Break(());
                        }
                        write_slot[fb_len..fb_len + half.len()].copy_from_slice(half);
                        if eof_cnt == 0
                            && sync_pass == 0
                            && verify_jpeg_soi(&write_slot[..256]).is_none()
                        {
                            missed_soi = true;
                            return core::ops::ControlFlow::Break(());
                        }
                        fb_len += half.len();
                        eof_cnt += 1;
                        if (eof_cnt & 7) == 0 {
                            feed_rtc_wdt();
                            poll_net();
                        }
                        core::ops::ControlFlow::Continue(())
                    },
                );
                match drained {
                    Err(_) => {
                        // LL-07: ring overrun or descriptor error; the
                        // frame is corrupt and must not be committed.
                        FW_STATS.inc_overflow_aborts();
                        dma_failed = true;
                        let _ = i2s_cam.stop();
                        break 'dma_loop;
                    }
                    Ok(_) if missed_soi => {
                        let _ = i2s_cam.stop();
                        missed_soi_on_fast_pass = true;
                        break 'dma_loop;
                    }
                    Ok(_) if slot_full => {
                        let _ = i2s_cam.stop();
                        break 'dma_loop;
                    }
                    Ok(n) if n > 0 => {
                        feed_rtc_wdt();
                        last_eof_ms = now_millis();
                        continue;
                    }
                    Ok(_) => {}
                }

                if eof_cnt > 0 {
                    let vsync_ended = seen_vsync_high
                        && !read_vsync()
                        && !read_vsync()
                        && !read_vsync()
                        && !read_vsync();
                    if vsync_ended || now_millis().saturating_sub(last_eof_ms) >= 25 {
                        // `stop()` halts and resets the inlink DMA and
                        // issues `memw` (LL-21).
                        let _ = i2s_cam.stop();
                        // LL-05: take halves the owner gate still held back,
                        // then the partially written tail half,
                        // unconditionally. Poisoning (LL-06) makes unwritten
                        // bytes read as `DMA_POISON_BYTE`, never as stale
                        // markers.
                        loop {
                            let more = drain.pending() > 0;
                            let Ok(n) = drain.drain_tail_half(
                                desc_slice,
                                dma_slice,
                                &mut i2s_cam.dma_status(),
                                &mut chunk,
                            ) else {
                                break;
                            };
                            let tail = &chunk[..n];
                            if tail.iter().any(|&b| b != esp32_cam_ll::DMA_POISON_BYTE) {
                                if fb_len + n > write_slot.len() {
                                    break;
                                }
                                write_slot[fb_len..fb_len + n].copy_from_slice(tail);
                                fb_len += n;
                                eof_cnt += 1;
                            }
                            if !more {
                                break;
                            }
                        }
                        break;
                    }
                }
            }
        }
        last_int_raw |= drain.int_raw_seen();

        if !missed_soi_on_fast_pass {
            break;
        }
    }

    let _ = i2s_cam.stop();
    feed_rtc_wdt();
    poll_net();

    let mut head_bytes = [0u8; 3];
    let mut commit_len = None;
    {
        let write_slot = write_lease.as_mut_slice();
        if fb_len > 0 {
            head_bytes[0] = write_slot[0];
        }
        if fb_len > 1 {
            head_bytes[1] = write_slot[1];
        }
        if fb_len > 2 {
            head_bytes[2] = write_slot[2];
        }
        if fb_len >= 64 && !dma_failed {
            if let Some(soi_pos) = verify_jpeg_soi(&write_slot[..fb_len.min(256)]) {
                let slice_from_soi = &write_slot[soi_pos..fb_len];
                // CONV-10: probe only the last chunk plus a margin.
                if let Some(eoi_rel) = esp32_cam_ll::find_jpeg_eoi_tail(
                    slice_from_soi,
                    esp32_cam_ll::JPEG_UNPACKED_HALF_BUFFER_SIZE,
                ) {
                    let exact_len = eoi_rel + 2;
                    if exact_len >= 64 {
                        if soi_pos > 0 {
                            write_slot.copy_within(soi_pos..soi_pos + exact_len, 0);
                        }
                        commit_len = Some(exact_len);
                    }
                }
            }
        }
    }

    if let Some(exact_len) = commit_len {
        if write_lease.commit(exact_len).is_ok() {
            camera.set_frame_size(current_fs);
            return Ok(exact_len);
        }
    }

    Err((
        eof_cnt,
        fb_len,
        head_bytes[0],
        head_bytes[1],
        head_bytes[2],
        last_int_raw,
    ))
}

/// Why Core 1 abandoned the frame it was writing into [`FRAME_POOL`].
#[cfg(target_arch = "xtensa")]
#[derive(Clone, Copy)]
enum Core1Abort {
    /// The first chunk carried no JPEG SOI.
    SoiMiss,
    /// The frame exceeded [`PSRAM_JPEG_SLOT_BYTES`].
    Overflow,
    /// The DMA ring lapped or reported a descriptor error (LL-07).
    DmaFault,
    /// Core 0 requested a pause.
    Paused,
}

/// Core-1-exclusive `.bss` unpack buffer keeping `core1_camera_producer_loop`
/// stack frames below 512 bytes on the 8 KiB Core 1 stack (`LOGIC-011`).
#[cfg(target_arch = "xtensa")]
#[repr(C, align(4))]
struct Core1WorkBuffers {
    unpack_buf: [u8; esp32_cam_ll::JPEG_UNPACKED_HALF_BUFFER_SIZE],
}

#[cfg(target_arch = "xtensa")]
impl Core1WorkBuffers {
    const fn new() -> Self {
        Self {
            unpack_buf: [0u8; esp32_cam_ll::JPEG_UNPACKED_HALF_BUFFER_SIZE],
        }
    }
}

#[cfg(target_arch = "xtensa")]
static CORE1_WORK_BUFS: Core1TakeCell<Core1WorkBuffers> =
    Core1TakeCell::new(Core1WorkBuffers::new());

/// Copies one filtered DMA half-buffer directly into the leased PSRAM slot,
/// trimming leading bytes before JPEG SOI (`FF D8`) on the first chunk so zero
/// post-frame memmove or Core 0 byte copies are ever needed.
// DEVIATION R8-8: Xtensa-only Core 1 pool writer uses target_arch conditional compilation while host and Xtensa targets both run Clippy -D warnings. Approved by user on 2026-12-14.
#[cfg(target_arch = "xtensa")]
#[inline(never)]
fn core1_write_chunk_to_slot(
    chunk: &[u8],
    dst: &mut [u8],
    is_first_chunk: &mut bool,
    total_bytes: &mut usize,
) -> Result<(), Core1Abort> {
    let payload = if *is_first_chunk {
        let scan_end = chunk.len().min(256);
        let Some(soi_pos) = verify_jpeg_soi(&chunk[..scan_end]) else {
            return Err(Core1Abort::SoiMiss);
        };
        &chunk[soi_pos..]
    } else {
        if chunk.is_empty() {
            return Ok(());
        }
        chunk
    };
    let next_total = total_bytes
        .checked_add(payload.len())
        .ok_or(Core1Abort::Overflow)?;
    if next_total > dst.len() {
        return Err(Core1Abort::Overflow);
    }
    dst[*total_bytes..next_total].copy_from_slice(payload);
    *is_first_chunk = false;
    *total_bytes = next_total;
    if CORE1_PAUSE_STATE.is_pause_requested() {
        return Err(Core1Abort::Paused);
    }
    Ok(())
}

/// Validates trailing JPEG EOI directly in PSRAM and commits or aborts the
/// Core 1 [`klipper_cam_fw::WriteSlotLease`]. Placed in Flash `.text` (never
/// called while Core 1 is parked) to keep IRAM below the Wave 11 ceiling.
#[cfg(target_arch = "xtensa")]
#[inline(never)]
fn core1_commit_pool_frame(
    mut write_lease: klipper_cam_fw::WriteSlotLease<'static, 'static, Esp32SharedPsramSync>,
    total_bytes: usize,
) {
    let eoi_len = {
        let dst = write_lease.as_mut_slice();
        let bounded = total_bytes.min(dst.len());
        esp32_cam_ll::find_jpeg_eoi_tail(
            &dst[..bounded],
            esp32_cam_ll::JPEG_UNPACKED_HALF_BUFFER_SIZE,
        )
        .map(|rel| rel + 2)
    };
    if let Some(exact_len) = eoi_len {
        if exact_len >= 64 {
            match write_lease.commit(exact_len) {
                Ok(_) => {
                    FW_STATS.inc_c1_pushed();
                    FW_STATS.record_frame_bytes(exact_len as u32);
                    return;
                }
                Err(FramePoolError::Parked) => return,
                Err(_) => {
                    FW_STATS.inc_ring_full_events();
                    FW_STATS.inc_c1_dropped();
                    return;
                }
            }
        }
    }
    FW_STATS.inc_c0_validation_failures();
    FW_STATS.inc_c1_dropped();
}

/// Acquires a free PSRAM write slot lease from [`FRAME_POOL`] in Flash `.text`
/// (called once per frame while SPI0 Flash cache is enabled) to keep IRAM below
/// the Wave 11 ceiling.
#[cfg(target_arch = "xtensa")]
#[inline(never)]
fn core1_try_acquire_write_lease(
) -> Option<klipper_cam_fw::WriteSlotLease<'static, 'static, Esp32SharedPsramSync>> {
    match FRAME_POOL.try_acquire_write(AcquirePolicy::PreserveLatest) {
        Ok(lease) => Some(lease),
        Err(FramePoolError::Parked) => None,
        Err(_) => {
            FW_STATS.inc_ring_full_events();
            FW_STATS.inc_c1_dropped();
            None
        }
    }
}

/// Aborts an incomplete Core 1 [`klipper_cam_fw::WriteSlotLease`] and optionally
/// poisons the DMA buffer from `.cold.text` so `WriteSlotLease::drop` is never
/// inlined into the IRAM producer loop.
#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn core1_abort_pool_frame(
    write_lease: klipper_cam_fw::WriteSlotLease<'static, 'static, Esp32SharedPsramSync>,
    dma_slice: Option<&mut [u8]>,
    c1_drop_counted: bool,
) {
    if !c1_drop_counted {
        FW_STATS.inc_c1_dropped();
    }
    if let Some(dma) = dma_slice {
        dma.fill(esp32_cam_ll::DMA_POISON_BYTE);
    }
    write_lease.abort();
}

/// Records a Core 1 frame abort in `FW_STATS`. Returns whether the frame was
/// already counted as dropped.
#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn core1_count_abort(reason: Core1Abort) -> bool {
    match reason {
        Core1Abort::SoiMiss => {
            FW_STATS.inc_soi_miss();
            FW_STATS.inc_c1_dropped();
            true
        }
        Core1Abort::Overflow | Core1Abort::DmaFault => {
            FW_STATS.inc_overflow_aborts();
            FW_STATS.inc_c1_dropped();
            true
        }
        Core1Abort::Paused => false,
    }
}

/// Parks Core 1 inside IRAM after stopping I2S0 DMA and confirming no active
/// `&mut` DMA references exist (`M-019`, `M-077`). Never acknowledges a pause
/// if I2S0 DMA cannot be stopped.
#[cfg(target_arch = "xtensa")]
#[esp_hal::ram]
fn core1_handle_pause_if_requested(i2s_cam: &mut Esp32I2sCamera, aligned_from_eof: &mut bool) {
    if !CORE1_PAUSE_STATE.is_pause_requested() {
        return;
    }
    let mut stopped = i2s_cam.stop();
    if !stopped {
        FW_STATS.inc_i2s_stop_timeouts();
        // JUSTIFICATION: Hard-reset I2S0 DMA hardware when soft stop times out
        // so DMA cannot write while Core 0 disables SPI flash cache (`M-077`).
        // SAFETY: Core 1 owns `i2s_cam`; MMIO registers are valid ESP32 I2S0.
        unsafe {
            esp32_cam_ll::emergency_stop_i2s0_hw();
        }
        stopped = i2s_cam.stop();
    }
    *aligned_from_eof = false;
    if !stopped {
        // Refuse to acknowledge pause while DMA stop is unconfirmed (`M-077`).
        return;
    }
    let epoch = CORE1_PAUSE_STATE.req_epoch();
    if epoch != 0 && CORE1_PAUSE_STATE.is_pause_requested() {
        CORE1_PAUSE_STATE.ack_paused(epoch);
        while CORE1_PAUSE_STATE.is_pause_requested() {
            core::hint::spin_loop();
        }
        CORE1_PAUSE_STATE.clear_ack();
    }
}

/// Spins in Core 1 IRAM while Core 0 quiesces `SPI0` during an HT20 64-QAM
/// A-MPDU burst so Core 1 issues zero `SPI0` Flash or external PSRAM accesses
/// on the shared `SD0..SD3` (`GPIO 7..10`) pins (`<= 1.67 ms` fail-open cap).
#[cfg(target_arch = "xtensa")]
#[inline(always)]
fn core1_wait_ht_spi0_quiesce() {
    const MAX_HT_QUIESCE_WAIT_CYCLES: u32 = 400_000;
    const MAX_HT_QUIESCE_WAIT_ITERS: u32 = 400_000;
    if !esp32_cam_wifi_mac::is_ht_burst_spi0_quiesced() {
        return;
    }
    let start = ccount();
    for _ in 0..MAX_HT_QUIESCE_WAIT_ITERS {
        if !esp32_cam_wifi_mac::is_ht_burst_spi0_quiesced() {
            break;
        }
        if ccount().wrapping_sub(start) >= MAX_HT_QUIESCE_WAIT_CYCLES {
            break;
        }
    }
}

// DEVIATION R2-9, R2-10, R4-2, R8-2, R8-8, R9-1, R9-2: Legacy Xtensa Core 1 DMA producer exceeds 60 lines and retains pre-existing producer loop and SPSC unsafe blocks under S-4. Approved by user on 2026-12-14.
#[cfg(target_arch = "xtensa")]
#[esp_hal::ram]
fn core1_camera_producer_loop() -> ! {
    const GPIO_IN_REG: *const u32 = 0x3FF4_403C as *const u32;

    // Synchronize with Core 0 startup handoff via `Acquire` barrier (`M-077`).
    while !CORE1_ACTIVE.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }

    // Take sole owned `Esp32I2sCamera` from atomic `OnceOptionSlot` (`M-080`).
    let Some(mut i2s_cam) = HW_I2S_CAM.take() else {
        loop {
            if CORE1_PAUSE_STATE.is_pause_requested() {
                let epoch = CORE1_PAUSE_STATE.req_epoch();
                if epoch != 0 {
                    CORE1_PAUSE_STATE.ack_paused(epoch);
                    while CORE1_PAUSE_STATE.is_pause_requested() {
                        core::hint::spin_loop();
                    }
                    CORE1_PAUSE_STATE.clear_ack();
                }
            }
            core::hint::spin_loop();
        }
    };

    let dma_cfg = esp32_cam_ll::DmaSizeConfig {
        dma_bytes_per_item: 4,
        dma_buffer_size: 32768,
        dma_half_buffer_size: 4096,
        dma_half_buffer_cnt: 8,
        dma_node_buffer_size: 2048,
        dma_node_cnt: 16,
        lines_per_node: 1,
        nodes_per_line: 1,
        lines_per_half_buffer: 1,
        image_size: PSRAM_JPEG_SLOT_BYTES,
    };

    // WP-06: completed half-buffers are consumed only through the shared ll
    // drain (EOF position + owner write-back gate, poison, single-store
    // re-arm, ring-overrun detection).
    let Ok(mut drain) = esp32_cam_ll::HalfDrain::new(
        8,
        2048,
        i2s_cam.filter(),
        esp32_cam_ll::DrainGate::OwnerWriteback,
    ) else {
        let mut dummy_aligned = false;
        loop {
            core1_handle_pause_if_requested(&mut i2s_cam, &mut dummy_aligned);
            core::hint::spin_loop();
        }
    };

    let read_vsync = || -> bool {
        // JUSTIFICATION: Poll camera VSYNC level directly from GPIO_IN_REG.
        // SAFETY:
        // 1. Alignment & Non-null: `0x3FF4_403C` is 4-byte aligned MMIO.
        // 2. Layout: 32-bit GPIO input status register.
        // 3. Provenance: ESP32 DPORT/GPIO peripheral address space.
        // 4. Aliasing: Read-only volatile MMIO load.
        // 5. Volatile: `read_volatile` prevents loop hoisting.
        // 6. Unwind safety: Cannot panic.
        ((unsafe { core::ptr::read_volatile(GPIO_IN_REG) } >> 25) & 1) != 0
    };

    // Startup DMA ring build check (`M-078`): never fall through on error.
    let startup_ring_ok = if let Some(mut lease) = I2S_DMA_STORAGE.try_borrow() {
        let (desc_slice, dma_slice) = lease.parts_mut();
        dma_slice.fill(esp32_cam_ll::DMA_POISON_BYTE);
        build_circular_ring(desc_slice, dma_slice, 2048).is_ok()
    } else {
        false
    };
    if !startup_ring_ok {
        FW_STATS.inc_ring_build_failures();
        let mut dummy_aligned = false;
        loop {
            core1_handle_pause_if_requested(&mut i2s_cam, &mut dummy_aligned);
            core::hint::spin_loop();
        }
    }

    let Some(mut work_bufs_ptr) = CORE1_WORK_BUFS.take_ptr() else {
        let mut dummy_aligned = false;
        loop {
            core1_handle_pause_if_requested(&mut i2s_cam, &mut dummy_aligned);
            core::hint::spin_loop();
        }
    };
    // JUSTIFICATION: Claim sole mutable reference to Core-1-exclusive `.bss`
    // working buffers after `CORE1_WORK_BUFS.take_ptr()` succeeded on `AppCpu`.
    // SAFETY:
    // 1. Preconditions: `take_ptr()` enforces `Cpu::current() == Cpu::AppCpu`
    //    and single-shot `AcqRel` CAS transition `false -> true`.
    // 2. Alignment: `Core1WorkBuffers` is `#[repr(C, align(4))]` in `.bss`.
    // 3. Provenance & Lifetime: Static `.bss` storage lives for `'static`.
    // 4. Aliasing: No other pointer or reference is ever created.
    // 5. Synchronization: `AcqRel` CAS orders prior initialization.
    // 6. Panic Safety: Bare-metal firmware builds with `panic = "abort"`.
    let work_bufs = unsafe { work_bufs_ptr.as_mut() };
    let unpack_buf = &mut work_bufs.unpack_buf;
    let mut aligned_from_eof = false;
    let mut last_vsync_cycles = 0u32;

    loop {
        if CORE1_PAUSE_STATE.is_pause_requested() {
            // No `I2sDmaLease` / `&mut` DMA references exist while parked.
            core1_handle_pause_if_requested(&mut i2s_cam, &mut aligned_from_eof);
            continue;
        }

        if !aligned_from_eof || read_vsync() {
            let mut paused = false;
            let mut saw_high = read_vsync();
            if !saw_high {
                for spin in 0..3_000_000u32 {
                    if (spin & 0x3FF) == 0 && CORE1_PAUSE_STATE.is_pause_requested() {
                        paused = true;
                        break;
                    }
                    if read_vsync() {
                        saw_high = true;
                        break;
                    }
                    core::hint::spin_loop();
                }
            }
            if paused {
                continue;
            }
            if !saw_high {
                // VSYNC stuck low (`M-221` / `C3-060`): do not record bogus
                // period or arm unaligned DMA.
                VSYNC_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
                FW_STATS.inc_c1_dropped();
                last_vsync_cycles = 0;
                aligned_from_eof = false;
                continue;
            }
            let mut saw_low = false;
            for spin in 0..4_000_000u32 {
                if (spin & 0x3FF) == 0 && CORE1_PAUSE_STATE.is_pause_requested() {
                    paused = true;
                    break;
                }
                if !read_vsync() {
                    saw_low = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if paused {
                continue;
            }
            if !saw_low {
                // VSYNC stuck high (`M-221` / `C3-060`): skip bogus period.
                VSYNC_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
                FW_STATS.inc_c1_dropped();
                last_vsync_cycles = 0;
                aligned_from_eof = false;
                continue;
            }
        }

        let vsync_cycles = ccount();
        if last_vsync_cycles != 0 {
            let delta = vsync_cycles.wrapping_sub(last_vsync_cycles);
            FW_STATS.record_sensor_period_us(delta / 240);
        }
        last_vsync_cycles = vsync_cycles;

        // Scope DMA buffer lease strictly to a single capture iteration so zero
        // `&'static mut` DMA references exist across pause windows (`M-077`).
        let Some(mut dma_lease) = I2S_DMA_STORAGE.try_borrow() else {
            aligned_from_eof = false;
            continue;
        };
        let (desc_slice, dma_slice) = dma_lease.parts_mut();

        if build_circular_ring(desc_slice, dma_slice, 2048).is_err() {
            FW_STATS.inc_ring_build_failures();
            aligned_from_eof = false;
            continue;
        }
        let first_desc_addr = (core::ptr::from_ref(&desc_slice[0]) as usize as u32) & 0x000F_FFFF;

        core1_wait_ht_spi0_quiesce();
        let Some(mut write_lease) = core1_try_acquire_write_lease() else {
            aligned_from_eof = false;
            continue;
        };

        // `start()` clears the stale `IN_SUC_EOF` / `IN_DSCR_ERR` /
        // `IN_DSCR_EMPTY` latches before arming the DMA.
        // JUSTIFICATION: Starts I2S0 DMA on the leased static ring.
        // SAFETY:
        // 1. Alignment & Non-null: `first_desc_addr` is `desc_slice[0]`, a
        //    4-byte aligned static in internal DRAM.
        // 2. Layout: `build_circular_ring` linked 16 x 2048-byte nodes over
        //    the 4-byte aligned 32 KiB buffer in internal DRAM.
        // 3. Provenance: `I2S_DMA_STORAGE` lives for `'static`.
        // 4. Aliasing: Core 1 holds `I2sDmaLease`; while DMA runs it is touched
        //    only through `HalfDrain`, and every frame ends with `stop()`.
        // 5. Synchronization: `start_raw` fences (`memw`) before `in_link`.
        // 6. Unwind safety: Diverging loop in `no_std` firmware.
        if !unsafe { i2s_cam.start_raw(&dma_cfg, first_desc_addr) } {
            core1_abort_pool_frame(write_lease, None, true);
            aligned_from_eof = false;
            continue;
        }
        drain.reset();

        let mut is_first_chunk = true;
        let mut total_bytes = 0usize;
        let mut aborted = false;
        let mut seen_vsync_high = false;
        let mut idle_spins = 0u32;
        let mut c1_drop_counted = false;

        {
            let slot_dst = write_lease.as_mut_slice();
            'frame_poll: loop {
                if (idle_spins & 0x3FF) == 0 && CORE1_PAUSE_STATE.is_pause_requested() {
                    aborted = true;
                    c1_drop_counted = true;
                    aligned_from_eof = false;
                    break 'frame_poll;
                }

                let vsync_now = read_vsync();
                if vsync_now {
                    seen_vsync_high = true;
                }

                core1_wait_ht_spi0_quiesce();

                // FW-CORE-02: consume only halves the DMA has finished; the EOF
                // bit is only a wake-up hint inside the drain.
                let mut sink_abort: Option<Core1Abort> = None;
                let drained = drain.drain_ready_halves(
                    desc_slice,
                    dma_slice,
                    &mut i2s_cam.dma_status(),
                    unpack_buf,
                    |chunk: &[u8]| {
                        core1_wait_ht_spi0_quiesce();
                        match core1_write_chunk_to_slot(
                            chunk,
                            slot_dst,
                            &mut is_first_chunk,
                            &mut total_bytes,
                        ) {
                            Ok(()) => core::ops::ControlFlow::Continue(()),
                            Err(reason) => {
                                sink_abort = Some(reason);
                                core::ops::ControlFlow::Break(())
                            }
                        }
                    },
                );
                let (drained_halves, abort) = match drained {
                    Ok(n) => (n, sink_abort),
                    Err(_) => (0, Some(Core1Abort::DmaFault)),
                };
                if let Some(reason) = abort {
                    if matches!(reason, Core1Abort::Paused) {
                        c1_drop_counted = true;
                    } else {
                        c1_drop_counted |= core1_count_abort(reason);
                    }
                    aborted = true;
                    aligned_from_eof = false;
                    break 'frame_poll;
                }
                if drained_halves > 0 {
                    idle_spins = 0;
                    continue 'frame_poll;
                }

                if !is_first_chunk {
                    let vsync_ended = seen_vsync_high
                        && !vsync_now
                        && !read_vsync()
                        && !read_vsync()
                        && !read_vsync();
                    if vsync_ended || idle_spins >= 600_000 {
                        let _ = i2s_cam.stop();
                        aligned_from_eof = vsync_ended && !read_vsync();

                        loop {
                            let more = drain.pending() > 0;
                            let Ok(n) = drain.drain_tail_half(
                                desc_slice,
                                dma_slice,
                                &mut i2s_cam.dma_status(),
                                unpack_buf,
                            ) else {
                                break;
                            };
                            let tail = &unpack_buf[..n];
                            let has_data = tail.iter().any(|&b| b != esp32_cam_ll::DMA_POISON_BYTE);
                            let accept = has_data && (more || total_bytes + n <= slot_dst.len());
                            let accepted = if accept {
                                core1_wait_ht_spi0_quiesce();
                                core1_write_chunk_to_slot(
                                    tail,
                                    slot_dst,
                                    &mut is_first_chunk,
                                    &mut total_bytes,
                                )
                            } else {
                                Ok(())
                            };
                            if let Err(reason) = accepted {
                                if matches!(reason, Core1Abort::Paused) {
                                    c1_drop_counted = true;
                                } else {
                                    c1_drop_counted |= core1_count_abort(reason);
                                }
                                aborted = true;
                                aligned_from_eof = false;
                                break;
                            }
                            if !more {
                                break;
                            }
                        }
                        break 'frame_poll;
                    }
                }

                idle_spins = idle_spins.wrapping_add(1);
                if idle_spins >= 4_000_000 {
                    FW_STATS.inc_c1_dropped();
                    c1_drop_counted = true;
                    aborted = true;
                    aligned_from_eof = false;
                    break 'frame_poll;
                }
                core::hint::spin_loop();
            }
        }

        if !i2s_cam.stop() {
            FW_STATS.inc_i2s_stop_timeouts();
        }

        core1_wait_ht_spi0_quiesce();
        if aborted || is_first_chunk || total_bytes < 64 {
            core1_abort_pool_frame(write_lease, Some(dma_slice), c1_drop_counted);
        } else {
            core1_commit_pool_frame(write_lease, total_bytes);
        }
        // `write_lease` and `dma_lease` are both released before the next loop
        // iteration or `core1_handle_pause_if_requested()` park window.
    }
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn poll_deferred_rollback_cancel(
    runtime: &mut FirmwareRuntime,
    flash_adapter: &mut EspFlashAdapter<'_>,
    now_ms: u64,
    last_retry_ms: &mut u64,
) {
    if runtime.server.is_reboot_scheduled() {
        return;
    }
    if runtime.ip_confirmed
        && runtime.first_http_served
        && !runtime.rollback_cancelled
        && (*last_retry_ms == 0 || now_ms.saturating_sub(*last_retry_ms) >= 2_000)
    {
        *last_retry_ms = now_ms;
        let cancel_res =
            klipper_cam_fw::Core1PauseGuard::with_core1_paused(&XtensaCore1Park, || {
                runtime.try_cancel_rollback_with_flash(flash_adapter)
            });
        match cancel_res {
            Ok(true) => {
                print_kcam_args(format_args!(
                    "[OTA] Rollback cancelled; slot {:?} marked Valid",
                    runtime.server.ota_manager.active_slot()
                ));
            }
            Ok(false) => {}
            Err(err) => {
                OTA_FLASH_ERRORS.fetch_add(1, Ordering::Relaxed);
                print_kcam_args(format_args!(
                    "[OTA] Rollback cancel failed ({:?}); will retry",
                    err
                ));
            }
        }
    }
}

#[cfg(target_arch = "xtensa")]
struct PsramBuffers {
    p80_rx_bufs: [&'static mut [u8]; PORT80_SOCKET_COUNT],
    p80_tx_bufs: [&'static mut [u8]; PORT80_SOCKET_COUNT],
    p80_hdr_bufs: [&'static mut [u8]; PORT80_SOCKET_COUNT],
    p80_resp_bufs: [&'static mut [u8]; PORT80_SOCKET_COUNT],
    tcp81_rx_bufs: [&'static mut [u8]; PORT81_SOCKET_COUNT],
    tcp81_tx_bufs: [&'static mut [u8]; PORT81_SOCKET_COUNT],
    free_psram_bytes: u32,
}

#[cfg(target_arch = "xtensa")]
struct WifiDmaSlot {
    taken: AtomicBool,
    dma: UnsafeCell<core::mem::MaybeUninit<WifiDmaBuffers>>,
}

// DEVIATION R9-1: Share single static internal-DRAM Wi-Fi LMAC DMA buffer slot across Sync static storage. Approved by user on 2026-12-13.
// JUSTIFICATION: Hardware Wi-Fi LMAC DMA requires internal DRAM (`0x3FFA_E000..=0x3FFF_FFFF`)
// while the ~214 KiB CPU-only FSM state of `Esp32StaWifiDriver` resides in external PSRAM.
// SAFETY:
// 1. Preconditions: `WifiDmaSlot::take_and_init()` enforces `Cpu::ProCpu` affinity
//    and atomically grants at most one `&'static mut` via `compare_exchange`.
// 2. Alignment & Layout: `WifiDmaBuffers` is 4-byte aligned in static internal DRAM `.bss`.
// 3. Provenance & Lifetime: Static storage lives for `'static`.
// 4. Aliasing: Only Core 0 initialization takes and owns the `&'static mut`.
// 5. Synchronization: `AtomicBool` `AcqRel` CAS + Core 0 affinity check.
// 6. Panic Safety: Bare-metal firmware uses `panic = "abort"`.
#[cfg(target_arch = "xtensa")]
unsafe impl Sync for WifiDmaSlot {}

#[cfg(target_arch = "xtensa")]
impl WifiDmaSlot {
    const fn new() -> Self {
        Self {
            taken: AtomicBool::new(false),
            dma: UnsafeCell::new(core::mem::MaybeUninit::uninit()),
        }
    }

    // Single-shot CAS on `taken` + Core 0 check grants at most one `&'static mut`.
    #[allow(clippy::mut_from_ref)]
    fn take_and_init(&'static self) -> Option<&'static mut WifiDmaBuffers> {
        if Cpu::current() != Cpu::ProCpu {
            return None;
        }
        if self
            .taken
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }
        // DEVIATION R9-1, R9-2: Claim sole static internal-DRAM DMA slot and initialize in place without stack temporary. Approved by user on 2026-12-13.
        // JUSTIFICATION: Initializes `WifiDmaBuffers` (~26.8 KiB) directly inside static
        // internal DRAM `.bss` after single-shot Core 0 atomic CAS.
        // SAFETY:
        // 1. Preconditions: `Cpu::ProCpu` verified and CAS succeeded once.
        // 2. Alignment & Layout: `self.dma` is 4-byte aligned and sized for `WifiDmaBuffers`.
        // 3. Provenance & Lifetime: `&'static self` backs `'static` storage.
        // 4. Aliasing: No other reference can be formed after `taken == true`.
        // 5. Synchronization: `AcqRel` CAS publishes initialization ownership.
        // 6. Panic Safety: No panic occurs between CAS and return.
        let slot = unsafe { &mut *self.dma.get() };
        Some(WifiDmaBuffers::init_in_place(slot))
    }
}

#[cfg(target_arch = "xtensa")]
fn align_psram_wifi_driver_slot(
    buf: &'static mut [u8],
) -> Option<&'static mut core::mem::MaybeUninit<FwWifiDriver>> {
    let align = core::mem::align_of::<FwWifiDriver>();
    let size = core::mem::size_of::<FwWifiDriver>();
    let base = buf.as_mut_ptr();
    let offset = base.align_offset(align);
    if offset == usize::MAX {
        return None;
    }
    let end = offset.checked_add(size)?;
    if end > buf.len() {
        return None;
    }
    // DEVIATION R9-1, R9-2: Cast aligned verified PSRAM byte slice to `&'static mut MaybeUninit<FwWifiDriver>`. Approved by user on 2026-12-13.
    // JUSTIFICATION: Places the CPU-only `FwWifiDriver` FSM state in
    // external PSRAM (`0x3F80_0000`) with `StaticWifiDma` so no dead inline RX/TX
    // DMA ring wastes PSRAM and internal DRAM0 stays well below `0x3FFE_0000`.
    // SAFETY:
    // 1. Preconditions: `offset + size <= buf.len()` verified above with checked arithmetic.
    // 2. Alignment & Layout: `base.add(offset)` is aligned to `align_of::<FwWifiDriver>()`.
    // 3. Provenance & Lifetime: Derived from uniquely owned `&'static mut [u8]` carved from PSRAM.
    // 4. Aliasing: `buf` is consumed and never aliased elsewhere.
    // 5. Synchronization: Called once on Core 0 before Wi-Fi starts.
    // 6. Panic Safety: Pure pointer alignment; `MaybeUninit` imposes no init precondition.
    Some(unsafe {
        &mut *base
            .add(offset)
            .cast::<core::mem::MaybeUninit<FwWifiDriver>>()
    })
}

#[cfg(target_arch = "xtensa")]
const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<FwWifiDriver>();
    assert_send::<WifiDmaBuffers>();
    assert_send::<esp32_cam_wifi_mac::AmpduChainPool<8>>();
    assert_send::<Core1WorkBuffers>();
};

// Static internal DRAM0 `.bss` budget check (`LOGIC-038`):
// `WIFI_DMA_SLOT` (~26.8 KiB) + `WIFI_AMPDU_CHAIN_POOL` (~12.9 KiB) +
// `WIFI_ISR_RAW_RX_QUEUE<8>` (~13 KiB) + `CORE1_WORK_BUFS` (~2.1 KiB) remain
// in internal DRAM0 below `0x3FFE_0000` (check linker map on Xtensa build).
#[cfg(target_arch = "xtensa")]
static WIFI_DMA_SLOT: WifiDmaSlot = WifiDmaSlot::new();

#[cfg(target_arch = "xtensa")]
static WIFI_AMPDU_CHAIN_POOL: Core0TakeCell<esp32_cam_wifi_mac::AmpduChainPool<8>> =
    Core0TakeCell::new(esp32_cam_wifi_mac::AmpduChainPool::new());

/// `ETS_WIFI_MAC_INTR_SOURCE` (`esp_hal::peripherals::Interrupt::WIFI_MAC`,
/// source `0`) interrupt binding for [`esp32_cam_wifi_mac::irq::wifi_mac_hard_isr`].
///
/// Installed during default boot by `main()` via `wifi_mac_isr_opt_in::install`.
/// Reuses `esp_hal::interrupt::bind_handler` / `disable` (which manage
/// `__INTERRUPTS[0]` and `INTERRUPT_CORE0::core_0_intr_map(0)` with zero raw
/// MMIO addresses).
/// - All symbols reachable from `wifi_mac_hard_isr` live in `.iram1.text` / DRAM
///   with zero flash-cache misses during SPI flash ops.
/// - Core 0 poll sites route through `poll_net_device` (`poll_with_isr_rx`
///   when `driver.is_isr_rx_owned()` is `true`).
/// - `WIFI_ISR_RAW_RX_QUEUE` occupies `~39,000 B` for `IsrRawRxQueue<24>`
///   (reclaiming part of the `33.7 KiB` `.bss` freed by removing `CORE1_SPSC`).
#[cfg(target_arch = "xtensa")]
mod wifi_mac_isr_opt_in {
    use core::cell::UnsafeCell;
    use core::mem::MaybeUninit;
    use core::sync::atomic::{AtomicBool, Ordering};

    use super::FwWifiDriver;
    use esp32_cam_wifi_mac::irq::{wifi_mac_hard_isr, IsrRawRxQueue, WifiIsrContext};
    use esp_hal::interrupt::{bind_handler, disable, InterruptHandler, Priority};
    use esp_hal::peripherals::Interrupt;
    use esp_hal::system::Cpu;

    /// `IsrRawRxQueue<24>` (`23` usable MPDUs, `~39,000 B` on 32-bit ESP32).
    static WIFI_ISR_RAW_RX_QUEUE: IsrRawRxQueue<24> = IsrRawRxQueue::new();

    struct IsrActiveGuard(&'static AtomicBool);

    impl Drop for IsrActiveGuard {
        #[inline]
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }

    struct WifiIsrContextCell {
        ready: AtomicBool,
        active: AtomicBool,
        ctx: UnsafeCell<MaybeUninit<WifiIsrContext>>,
    }

    // JUSTIFICATION: Share the singleton `WifiIsrContext` between Core 0 setup
    // and the Core 0 `Interrupt::WIFI_MAC` ISR trampoline.
    // SAFETY:
    // 1. Preconditions: Only Core 0 installs and services `WIFI_MAC`.
    // 2. Alignment & Layout: `MaybeUninit<WifiIsrContext>` is naturally aligned in `.bss`.
    // 3. Provenance & Lifetime: Static storage lives for `'static`.
    // 4. Aliasing: `install` disables `Interrupt::WIFI_MAC` and masks local
    //    interrupts (`rsil 15`) while writing `ctx`; the ISR guards entry with
    //    `active.swap(true, AcqRel)` and passes only a raw pointer without
    //    forming `&mut WifiIsrContext` references.
    // 5. Synchronization: `Release` store on `ready` pairs with `Acquire` load.
    // 6. Panic Safety: Bare-metal firmware builds with `panic = "abort"`.
    unsafe impl Sync for WifiIsrContextCell {}

    static WIFI_ISR_CTX: WifiIsrContextCell = WifiIsrContextCell {
        ready: AtomicBool::new(false),
        active: AtomicBool::new(false),
        ctx: UnsafeCell::new(MaybeUninit::uninit()),
    };

    /// Returns a shared reference to the static [`IsrRawRxQueue<24>`] drained by
    /// `Esp32StaWifiDriver::poll_with_isr_rx`.
    pub fn raw_rx_queue() -> &'static IsrRawRxQueue<24> {
        &WIFI_ISR_RAW_RX_QUEUE
    }

    #[esp_hal::ram]
    extern "C" fn wifi_mac_isr_trampoline() {
        if !WIFI_ISR_CTX.ready.load(Ordering::Acquire) {
            return;
        }
        if WIFI_ISR_CTX.active.swap(true, Ordering::AcqRel) {
            return;
        }
        let _active_guard = IsrActiveGuard(&WIFI_ISR_CTX.active);
        if !WIFI_ISR_CTX.ready.load(Ordering::Acquire) {
            return;
        }
        // JUSTIFICATION: Invoke IRAM-resident `wifi_mac_hard_isr` with a raw
        // pointer to the initialized Core 0 `WifiIsrContext` without forming
        // `&mut Option<WifiIsrContext>` or `&mut WifiIsrContext` (`XBOUND-003`).
        // SAFETY:
        // 1. Preconditions: `WIFI_ISR_CTX.ready` is `true` only after `install`
        //    initialized `ctx`, and `active` excludes reentrant entry.
        // 2. Alignment: `ctx` slot has full alignment of `WifiIsrContext`.
        // 3. Provenance & Lifetime: Static `.bss` storage lives for `'static`.
        // 4. Aliasing: Raw pointer obtained directly from `UnsafeCell::get()`
        //    avoids creating any `&mut WifiIsrContext` alias in the trampoline.
        // 5. Synchronization: `ready` (`Acquire`/`Release`) and `active`
        //    (`AcqRel`/`Release`) serialize access across entry/exit.
        // 6. Panic Safety: Bare-metal firmware builds with `panic = "abort"`.
        unsafe {
            let ctx_ptr: *mut WifiIsrContext = WIFI_ISR_CTX.ctx.get().cast::<WifiIsrContext>();
            wifi_mac_hard_isr(ctx_ptr);
        }
    }

    /// Runs one pass of the RX service from the Core 0 task context.
    ///
    /// The ISR owns the RX ring. This call masks level-1 interrupts, which is
    /// the state in which the ISR runs, so the two cannot access the ring at the
    /// same time.
    pub fn service_rx() {
        if Cpu::current() != Cpu::ProCpu {
            return;
        }
        // JUSTIFICATION: Run the ISR body in the task context, because a halted
        // RX DMA does not raise `Interrupt::WIFI_MAC`.
        // SAFETY:
        // 1. Preconditions: Runs only on Core 0, where `install` bound the ISR.
        // 2. Alignment: Changes only `PS`; no memory operand.
        // 3. Provenance & Lifetime: `saved_ps` is a local register value.
        // 4. Aliasing: `rsil 1` masks the Priority1 `WIFI_MAC` interrupt, so no
        //    second pass can start before `PS` is restored.
        // 5. Synchronization: `rsync` finishes the `PS` write before return.
        // 6. Panic Safety: Bare-metal firmware builds with `panic = "abort"`.
        unsafe {
            let saved_ps: u32;
            core::arch::asm!("rsil {0}, 1", out(reg) saved_ps);
            wifi_mac_isr_trampoline();
            core::arch::asm!("wsr.ps {0}; rsync", in(reg) saved_ps);
        }
    }

    /// Binds `Interrupt::WIFI_MAC` to `wifi_mac_hard_isr` on `Cpu::ProCpu` and
    /// transfers `rx_ring` ownership to the ISR.
    ///
    /// # Safety
    ///
    /// Caller must ensure `driver` remains pinned and unmoved for `'static`
    /// and that the Core 0 loop switches to `poll_with_isr_rx` while armed.
    // JUSTIFICATION: Installing the Core 0 `Interrupt::WIFI_MAC` handler stores
    // `'static` raw pointers to the pinned RX DMA ring and IRAM queue.
    // SAFETY:
    // 1. Preconditions: Enforces `Cpu::current() == Cpu::ProCpu` and non-null
    //    `rx_ring_ptr`; caller pins `driver` for `'static`.
    // 2. Alignment: `rx_ring_ptr` and `WIFI_ISR_RAW_RX_QUEUE` are aligned.
    // 3. Provenance & Lifetime: Both targets live for `'static`.
    // 4. Aliasing: Interrupts are masked (`rsil 15`) and `Interrupt::WIFI_MAC`
    //    is disabled while writing `ctx`; `driver.set_isr_rx_owned(true)` stops
    //    task-context `pop_received()` access.
    // 5. Synchronization: `ready` transitions `false -> true` with `Release`.
    // 6. Panic Safety: Bare-metal firmware builds with `panic = "abort"`.
    pub unsafe fn install(driver: &mut FwWifiDriver) -> Result<(), &'static str> {
        if Cpu::current() != Cpu::ProCpu {
            return Err("wifi mac isr must install on Core 0");
        }
        disable(Cpu::ProCpu, Interrupt::WIFI_MAC);
        let rx_ring_ptr = driver.rx_ring_raw_ptr();
        if rx_ring_ptr.is_null() {
            return Err("rx_ring pointer is null");
        }
        // JUSTIFICATION: Mask local interrupts while installing the singleton
        // `WifiIsrContext` so no Core 0 handler can observe partial state.
        // SAFETY:
        // 1. Preconditions: `Interrupt::WIFI_MAC` is disabled on Core 0.
        // 2. Alignment: `WIFI_ISR_CTX.ctx` stores aligned `MaybeUninit`.
        // 3. Provenance & Lifetime: `rx_ring_ptr` and queue live for `'static`.
        // 4. Aliasing: `rsil 15` excludes preemption during pointer install.
        // 5. Synchronization: `Release` store publishes initialized `ctx`.
        // 6. Panic Safety: `saved_ps` is restored before returning.
        unsafe {
            let saved_ps: u32;
            core::arch::asm!("rsil {0}, 15", out(reg) saved_ps);
            WIFI_ISR_CTX.ready.store(false, Ordering::Release);
            WIFI_ISR_CTX.active.store(false, Ordering::Release);
            (*WIFI_ISR_CTX.ctx.get()).write(WifiIsrContext::new(
                rx_ring_ptr,
                Some(&WIFI_ISR_RAW_RX_QUEUE),
                None,
            ));
            driver.set_isr_rx_owned(true);
            WIFI_ISR_CTX.ready.store(true, Ordering::Release);
            core::arch::asm!("wsr.ps {0}; rsync", in(reg) saved_ps);
        }
        bind_handler(
            Interrupt::WIFI_MAC,
            InterruptHandler::new(wifi_mac_isr_trampoline, Priority::Priority1),
        );
        Ok(())
    }
}

#[cfg(target_arch = "xtensa")]
static WIFI_DRIVER_PSRAM_SLOT: OnceOptionSlot<&'static mut [u8]> = OnceOptionSlot::new();

#[cfg(target_arch = "xtensa")]
static PSRAM_BUFFERS: OnceOptionSlot<PsramBuffers> = OnceOptionSlot::new();

#[cfg(target_arch = "xtensa")]
static FIRMWARE_RUNTIME: OnceOptionSlot<FirmwareRuntime<'static>> = OnceOptionSlot::new();

#[cfg(target_arch = "xtensa")]
static HW_I2S_CAM: OnceOptionSlot<Esp32I2sCamera> = OnceOptionSlot::new();

#[cfg(target_arch = "xtensa")]
static SOCKET_STORAGE: Core0TakeCell<
    [smoltcp::iface::SocketStorage<'static>; 1 + PORT80_SOCKET_COUNT + PORT81_SOCKET_COUNT],
> = Core0TakeCell::new(
    [smoltcp::iface::SocketStorage::EMPTY; 1 + PORT80_SOCKET_COUNT + PORT81_SOCKET_COUNT],
);

#[cfg(target_arch = "xtensa")]
static P80_STATES: Core0TakeCell<[Port80WorkerState; PORT80_SOCKET_COUNT]> =
    Core0TakeCell::new([Port80WorkerState::EMPTY; PORT80_SOCKET_COUNT]);

#[cfg(target_arch = "xtensa")]
static P81_STATES: Core0TakeCell<[Port81WorkerState; PORT81_SOCKET_COUNT]> =
    Core0TakeCell::new([Port81WorkerState::EMPTY; PORT81_SOCKET_COUNT]);

#[cfg(target_arch = "xtensa")]
static P81_REQ_BUFS: Core0TakeCell<[[u8; 1024]; PORT81_SOCKET_COUNT]> =
    Core0TakeCell::new([[0u8; 1024]; PORT81_SOCKET_COUNT]);

#[cfg(target_arch = "xtensa")]
static P81_HDR_BUF: Core0TakeCell<[u8; 512]> = Core0TakeCell::new([0u8; 512]);

#[cfg(target_arch = "xtensa")]
static P81_ERR_BUF: Core0TakeCell<[u8; 512]> = Core0TakeCell::new([0u8; 512]);

#[cfg(target_arch = "xtensa")]
static P81_DRAIN_BUF: Core0TakeCell<[u8; 128]> = Core0TakeCell::new([0u8; 128]);

#[cfg(target_arch = "xtensa")]
#[inline(never)]
fn program_ov2640_over_sccb<B: klipper_cam_fw::SccbBus>(hw_sccb: &mut B) -> (bool, Option<Ov2640>) {
    use klipper_cam_fw::GainCeiling;

    let _ = hw_sccb.write_reg8(Ov2640::SLV_ADDR, 0xFF, 0x01);
    match Ov2640::detect(hw_sccb, Ov2640::SLV_ADDR) {
        Ok(id) => {
            let mut ov = Ov2640::from_id(Ov2640::SLV_ADDR, id);
            // Program PixelFormat::Jpeg BEFORE set_framesize(FrameSize::Hd) so
            // set_window selects the JPEG CLKRC/PCLK dividers (`div = 12`),
            // then apply OV2640 ISP settings
            let prog_ok = ov.reset(hw_sccb).is_ok()
                && ov.select_pixformat(PixelFormat::Jpeg).is_ok()
                && ov.set_framesize(hw_sccb, FrameSize::Hd).is_ok()
                && ov.set_gainceiling(hw_sccb, GainCeiling::X2).is_ok()
                && ov.set_bpc(hw_sccb, false).is_ok()
                && ov.set_wpc(hw_sccb, true).is_ok()
                && ov.set_lenc(hw_sccb, true).is_ok()
                && ov.set_quality(hw_sccb, DEFAULT_JPEG_QUALITY as i32).is_ok()
                && ov.init_status(hw_sccb).is_ok();
            print_kcam_args(format_args!(
                concat!(
                    "[HW-2] I2C0 SCCB (0x30) OV2640 DETECTED: ",
                    "PID=0x{:02X} VER=0x{:02X} MIDH=0x{:02X} MIDL=0x{:02X} HD_PROG={}"
                ),
                id.pid, id.ver, id.midh, id.midl, prog_ok
            ));
            (prog_ok, Some(ov))
        }
        Err(_) => {
            write_kcam_line(concat!(
                "[HW-2] I2C0 SCCB (GPIO26/GPIO27 @ 200kHz): ",
                "Bus active (no external OV2640 ribbon sensor ACK at 0x30)"
            ));
            (false, None)
        }
    }
}

// DEVIATION R4-2, R8-8, R9-1, R9-2: Legacy Xtensa PSRAM initialization exceeds 60 lines and retains pre-existing volatile test and slice creation unsafe blocks under S-4. Approved by user on 2026-12-14.
#[cfg(target_arch = "xtensa")]
#[inline(never)]
fn init_psram_and_run_hil(psram_ptr: *mut u8, psram_len: usize, xclk_hw_ok: bool) {
    use esp_println::println;
    use klipper_cam_fw::SYNTHETIC_HD_JFIF_FRAME;

    let min_split_psram_bytes =
        PSRAM_LOW_HIGH_SPLIT_BYTES + (PSRAM_JPEG_POOL_SLOTS * PSRAM_JPEG_SLOT_BYTES);
    let mut psram_rw_ok = false;
    if !psram_ptr.is_null()
        && psram_len >= REQUIRED_PSRAM_BYTES
        && psram_len >= min_split_psram_bytes
    {
        for attempt in 0..3u8 {
            // JUSTIFICATION: Volatile write/read to verify Low 2 MiB even/odd
            // lines (`POOL0`) AND High 2 MiB (`POOL1` in `LowHigh`) during boot.
            // SAFETY: `psram_ptr` is non-null and `psram_len >= 2 MiB + 1.5 MiB`.
            let ok = unsafe {
                let p_even = psram_ptr as *mut u32;
                let p_odd = psram_ptr.wrapping_add(32) as *mut u32;
                let p_high = psram_ptr.wrapping_add(PSRAM_LOW_HIGH_SPLIT_BYTES) as *mut u32;
                core::ptr::write_volatile(p_even, 0x55AA_55AA);
                let r1 = core::ptr::read_volatile(p_even);
                core::ptr::write_volatile(p_even, 0xA55A_A55A);
                let r2 = core::ptr::read_volatile(p_even);
                core::ptr::write_volatile(p_odd, 0x33CC_33CC);
                let r3 = core::ptr::read_volatile(p_odd);
                core::ptr::write_volatile(p_odd, 0xC33C_C33C);
                let r4 = core::ptr::read_volatile(p_odd);
                core::ptr::write_volatile(p_high, 0x6699_6699);
                let r5 = core::ptr::read_volatile(p_high);
                core::ptr::write_volatile(p_high, 0x9669_9669);
                let r6 = core::ptr::read_volatile(p_high);
                r1 == 0x55AA_55AA
                    && r2 == 0xA55A_A55A
                    && r3 == 0x33CC_33CC
                    && r4 == 0xC33C_C33C
                    && r5 == 0x6699_6699
                    && r6 == 0x9669_9669
            };
            if ok {
                psram_rw_ok = true;
                break;
            }
            if attempt < 2 {
                if !ensure_psram_qpi_mode_spi1() {
                    write_kcam_line("[PSRAM] QPI retry command timed out");
                }
                enable_app_cache_for_shared_psram();
                esp_hal::delay::Delay::new().delay_millis(10);
                feed_rtc_wdt();
            }
        }
    }
    if !psram_rw_ok {
        print_kcam_args(format_args!(
            "FATAL: PSRAM init/verify failed (ptr={:p}, len={}); resetting",
            psram_ptr, psram_len
        ));
        quiesce_psram_and_software_reset();
    }

    write_uart_line("============================================================");
    write_kcam_line("Bare-Metal Xtensa Rust Firmware v0.1.0");
    write_kcam_line("Target: ESP32-WROVER-DEV (240 MHz Dual-Core)");
    print_kcam_args(format_args!(
        "[PSRAM] Mapped {} bytes @ 0x{:08X} (40 MHz Flash / 40 MHz PSRAM)",
        psram_len, psram_ptr as usize
    ));
    write_uart_line("============================================================");

    let psram_all: &'static mut [u8];
    // JUSTIFICATION: Obtain mutable slice of mapped PSRAM memory region.
    // SAFETY: psram_ptr points to valid, allocated PSRAM heap memory.
    unsafe {
        psram_all = core::slice::from_raw_parts_mut(psram_ptr, psram_len);
    }
    PSRAM_MAPPED_BASE.store(psram_ptr as usize, Ordering::Release);
    PSRAM_MAPPED_LEN.store(psram_len, Ordering::Release);

    // Hardware cache-pool isolation under `PsramVaddrMode::LowHigh`:
    // - Low 2 MiB (`[0x3F80_0000, 0x3FA0_0000)`, `PRO_CPU` `POOL0`):
    //   `wifi_driver` + Port 80/81 TCP/HTTP buffers.
    // - High 2 MiB (`[0x3FA0_0000, 0x3FC0_0000)`, `APP_CPU` `POOL1`):
    //   `FRAME_POOL` (`4 x 384 KiB`), isolating Core 1 JPEG writes and Core 0
    //   JPEG reads completely from `PRO_CPU` `POOL0`.
    let (low_half, high_half) = psram_all.split_at_mut(PSRAM_LOW_HIGH_SPLIT_BYTES);
    let low_base = low_half.as_ptr() as usize;
    let low_end = low_base.saturating_add(low_half.len());
    let high_base = high_half.as_ptr() as usize;
    let high_end = high_base.saturating_add(high_half.len());

    let wifi_driver_psram_bytes =
        core::mem::size_of::<FwWifiDriver>() + core::mem::align_of::<FwWifiDriver>();
    let low_needed_bytes = wifi_driver_psram_bytes.saturating_add(PSRAM_CARVED_TCP_BUFFERS_BYTES);
    let high_needed_bytes = PSRAM_JPEG_POOL_SLOTS * PSRAM_JPEG_SLOT_BYTES;
    if low_half.len() < low_needed_bytes || high_half.len() < high_needed_bytes {
        quiesce_psram_and_software_reset();
    }

    let (wifi_driver_mem, low_rem) = low_half.split_at_mut(wifi_driver_psram_bytes);
    let wifi_start = wifi_driver_mem.as_ptr() as usize;
    let wifi_end = wifi_start.saturating_add(wifi_driver_mem.len());
    if wifi_start < low_base || wifi_end > low_end || !WIFI_DRIVER_PSRAM_SLOT.put(wifi_driver_mem) {
        quiesce_psram_and_software_reset();
    }

    let (p80_rx0, low_rem) = low_rem.split_at_mut(24 * 1024);
    let (p80_rx1, low_rem) = low_rem.split_at_mut(24 * 1024);
    let (p80_rx2, low_rem) = low_rem.split_at_mut(24 * 1024);
    let (p80_rx3, low_rem) = low_rem.split_at_mut(24 * 1024);
    let (p80_rx4, low_rem) = low_rem.split_at_mut(24 * 1024);
    let (p80_rx5, low_rem) = low_rem.split_at_mut(24 * 1024);
    let (p80_tx0, low_rem) = low_rem.split_at_mut(64 * 1024);
    let (p80_tx1, low_rem) = low_rem.split_at_mut(64 * 1024);
    let (p80_tx2, low_rem) = low_rem.split_at_mut(64 * 1024);
    let (p80_tx3, low_rem) = low_rem.split_at_mut(64 * 1024);
    let (p80_tx4, low_rem) = low_rem.split_at_mut(64 * 1024);
    let (p80_tx5, low_rem) = low_rem.split_at_mut(64 * 1024);
    let (p80_hdr0, low_rem) = low_rem.split_at_mut(4 * 1024);
    let (p80_hdr1, low_rem) = low_rem.split_at_mut(4 * 1024);
    let (p80_hdr2, low_rem) = low_rem.split_at_mut(4 * 1024);
    let (p80_hdr3, low_rem) = low_rem.split_at_mut(4 * 1024);
    let (p80_hdr4, low_rem) = low_rem.split_at_mut(4 * 1024);
    let (p80_hdr5, low_rem) = low_rem.split_at_mut(4 * 1024);
    let (p80_resp0, low_rem) = low_rem.split_at_mut(16 * 1024);
    let (p80_resp1, low_rem) = low_rem.split_at_mut(16 * 1024);
    let (p80_resp2, low_rem) = low_rem.split_at_mut(16 * 1024);
    let (p80_resp3, low_rem) = low_rem.split_at_mut(16 * 1024);
    let (p80_resp4, low_rem) = low_rem.split_at_mut(16 * 1024);
    let (p80_resp5, low_rem) = low_rem.split_at_mut(16 * 1024);

    let (tcp81_rx0, low_rem) = low_rem.split_at_mut(4 * 1024);
    let (tcp81_tx0, low_rem) = low_rem.split_at_mut(128 * 1024);
    let (tcp81_rx1, low_rem) = low_rem.split_at_mut(4 * 1024);
    let (tcp81_tx1, low_rem) = low_rem.split_at_mut(128 * 1024);
    let (tcp81_rx2, low_rem) = low_rem.split_at_mut(4 * 1024);
    let (tcp81_tx2, low_rem) = low_rem.split_at_mut(128 * 1024);

    let (jpeg_slot_0, high_rem) = high_half.split_at_mut(PSRAM_JPEG_SLOT_BYTES);
    let (jpeg_slot_1, high_rem) = high_rem.split_at_mut(PSRAM_JPEG_SLOT_BYTES);
    let (jpeg_slot_2, high_rem) = high_rem.split_at_mut(PSRAM_JPEG_SLOT_BYTES);
    let (jpeg_slot_3, high_rem) = high_rem.split_at_mut(PSRAM_JPEG_SLOT_BYTES);
    let slots_in_high_pool = [
        jpeg_slot_0.as_ptr() as usize,
        jpeg_slot_1.as_ptr() as usize,
        jpeg_slot_2.as_ptr() as usize,
        jpeg_slot_3.as_ptr() as usize,
    ]
    .iter()
    .all(|&s| s >= high_base && s.saturating_add(PSRAM_JPEG_SLOT_BYTES) <= high_end);
    if !slots_in_high_pool {
        quiesce_psram_and_software_reset();
    }

    let free_psram_bytes = low_rem.len().saturating_add(high_rem.len()) as u32;

    if FRAME_POOL
        .bind_slots([jpeg_slot_0, jpeg_slot_1, jpeg_slot_2, jpeg_slot_3])
        .is_err()
        || FRAME_POOL.seed_frame(&SYNTHETIC_HD_JFIF_FRAME).is_err()
    {
        quiesce_psram_and_software_reset();
    }

    if !PSRAM_BUFFERS.put(PsramBuffers {
        p80_rx_bufs: [p80_rx0, p80_rx1, p80_rx2, p80_rx3, p80_rx4, p80_rx5],
        p80_tx_bufs: [p80_tx0, p80_tx1, p80_tx2, p80_tx3, p80_tx4, p80_tx5],
        p80_hdr_bufs: [p80_hdr0, p80_hdr1, p80_hdr2, p80_hdr3, p80_hdr4, p80_hdr5],
        p80_resp_bufs: [
            p80_resp0, p80_resp1, p80_resp2, p80_resp3, p80_resp4, p80_resp5,
        ],
        tcp81_rx_bufs: [tcp81_rx0, tcp81_rx1, tcp81_rx2],
        tcp81_tx_bufs: [tcp81_tx0, tcp81_tx1, tcp81_tx2],
        free_psram_bytes,
    }) {
        quiesce_psram_and_software_reset();
    }

    record_boot_breadcrumb_post_wifi(3, 0, 0);
    feed_rtc_wdt();

    if OTA_ONLY_MODE {
        write_kcam_line("[OTA-ONLY] Camera HIL and I2S0 DMA setup skipped");
        return;
    }

    let check1 = hil_check_pins_and_xclk();
    feed_rtc_wdt();
    print_kcam_args(format_args!(
        "[HIL-1] WroverKitPins + XclkController: {}",
        if check1 { "PASS" } else { "FAIL" }
    ));

    let check2 = hil_check_sccb_and_ov2640_hd();
    feed_rtc_wdt();
    print_kcam_args(format_args!(
        concat!(
            "[HIL-2] Ov2640 1280x720 HD ",
            "(OV-105 HSIZE8=0xC8 VSIZE8=0x96 YOFFL=150): {}"
        ),
        if check2 { "PASS" } else { "FAIL" }
    ));

    let check3 = hil_check_ll_dma_and_i2s0();
    feed_rtc_wdt();
    print_kcam_args(format_args!(
        "[HIL-3] Esp32I2sCamera + Lldesc Circular DMA Ring: {}",
        if check3 { "PASS" } else { "FAIL" }
    ));

    let check4 = hil_check_jpeg_pool_and_http_ota();
    feed_rtc_wdt();
    print_kcam_args(format_args!(
        "[HIL-4] DCT JPEG + FramePool + Port 80/81 HTTP/MJPEG + OTA: {}",
        if check4 { "PASS" } else { "FAIL" }
    ));

    let all_ok = xclk_hw_ok && check1 && check2 && check3 && check4;
    println!(
        "[HIL SUMMARY] 7-Crate Bare-Metal Xtensa Self-Test: {}",
        if all_ok { "ALL PASS (100%)" } else { "FAIL" }
    );

    // LL-13: the single I2S0 owner (the self-test above dropped its claim).
    let Some(mut hw_i2s_cam) = Esp32I2sCamera::take() else {
        write_kcam_line("I2S0 is already claimed; camera disabled");
        return;
    };
    let ll_pins = WroverKitPins::PINS.to_ll_pin_config(false);
    let _ = hw_i2s_cam.set_pin(&ll_pins);
    let _ = hw_i2s_cam.config();
    let _ = hw_i2s_cam.set_sample_mode(PixelFormat::Jpeg, DEFAULT_XCLK_FREQ_HZ, 0x26);
    if !HW_I2S_CAM.put(hw_i2s_cam) {
        write_kcam_line("HW_I2S_CAM slot already initialized");
    }
}

#[cfg(target_arch = "xtensa")]
#[inline(never)]
fn capture_boot_dma_and_init_runtime(ov2640_hw_ok: bool, bc_prev: BreadcrumbPrevSummary) -> bool {
    use esp_hal::delay::Delay;
    use klipper_cam_fw::SYNTHETIC_HD_JFIF_FRAME;

    let delay = Delay::new();
    let ov2640_dma_ok = ov2640_hw_ok;
    let mut boot_dma_ok = false;
    let mut camera = CameraDriver::new_hd_default();

    if !FRAME_POOL.is_bound() {
        quiesce_psram_and_software_reset();
    }
    if ov2640_hw_ok {
        let _ = HW_I2S_CAM.with_mut(|hw_i2s_cam| {
            for attempt in 1..=3u8 {
                feed_rtc_wdt();
                match capture_live_hd_jpeg_with_diag(hw_i2s_cam, &mut camera, FrameSize::Hd, None) {
                    Ok(captured_len) => {
                        boot_dma_ok = true;
                        print_kcam_args(format_args!(
                            concat!(
                                "[HW-3] Live OV2640 I2S0 DMA 1280x720 ",
                                "JPEG Capture: PASS ({} bytes, attempt {}, inv=false)"
                            ),
                            captured_len, attempt
                        ));
                        break;
                    }
                    Err((eof_cnt, fb_len, b0, b1, b2, int_raw)) => {
                        print_kcam_args(format_args!(
                            concat!(
                                "[HW-3] Attempt {} (inv=false): ",
                                "eof_cnt={} fb_len={} ",
                                "head=[0x{:02X},0x{:02X},0x{:02X}] int_raw=0x{:08X}"
                            ),
                            attempt, eof_cnt, fb_len, b0, b1, b2, int_raw
                        ));
                        delay.delay_millis(25);
                    }
                }
            }
        });
    }
    if !boot_dma_ok {
        print_kcam_args(format_args!(
            concat!(
                "[HW-3] Live OV2640 I2S0 DMA Capture fallback: ",
                "using synthetic 1280x720 JFIF ({} bytes)"
            ),
            SYNTHETIC_HD_JFIF_FRAME.len()
        ));
    }
    write_uart_line("============================================================");

    feed_rtc_wdt();
    record_boot_breadcrumb_post_wifi(4, u8::from(boot_dma_ok), 0);
    print_kcam_args(format_args!(
        concat!(
            "[BREADCRUMB] prev_magic=0x{:08X} prev_boots={} ",
            "prev_reset=0x{:08X} prev_stage={} prev_ch={} prev_aid={} cur_boots={}"
        ),
        bc_prev.prev_magic,
        bc_prev.prev_boots,
        bc_prev.prev_reset,
        bc_prev.prev_stage,
        bc_prev.prev_ch,
        bc_prev.prev_aid,
        bc_prev.new_boots
    ));

    let mut runtime = FirmwareRuntime::new(KlipperCamConfig::WROVER_KIT_HD, camera);
    runtime.server.ota_manager = klipper_cam_fw::OtaDataManager::new();
    if !FIRMWARE_RUNTIME.put(runtime) {
        quiesce_psram_and_software_reset();
    }
    ov2640_dma_ok
}

#[cfg(target_arch = "xtensa")]
fn build_sta_config(ssid: &str, pass: &str, target_bssid: Option<[u8; 6]>) -> StaConnectConfig {
    match StaConnectConfig::from_slices(ssid.as_bytes(), pass.as_bytes(), target_bssid, -127) {
        Ok(cfg) => cfg,
        Err(_) => panic!(
            "[KLIPPER-CAM-RS] [CONFIG] WIFI_PASS rejected by the Wi-Fi driver; \
             refusing to start Wi-Fi"
        ),
    }
}

#[cfg(target_arch = "xtensa")]
static PROV_CONFIG_CELL: static_cell::StaticCell<ProvisionedConfig> =
    static_cell::StaticCell::new();

#[cfg(target_arch = "xtensa")]
#[inline(never)]
fn validate_wifi_station_config(boot_cfg: &KlipperCamConfig) -> (&'static str, &'static str) {
    use klipper_cam_fw::config::WifiAuthMode;
    use klipper_cam_fw::config::ALLOW_OPEN_WIFI;

    // FW-NET-03: validate the boot configuration and fail closed. A bad
    // configuration or passphrase stops boot; it never falls back to Open.
    let auth_mode = match boot_cfg.boot_wifi_auth(ALLOW_OPEN_WIFI) {
        Ok(mode) => mode,
        Err(e) => panic!("[KLIPPER-CAM-RS] [CONFIG] refusing to start Wi-Fi: {e}"),
    };
    // FW-NET-04: default or blank OTA token disables OTA/setup writes (403).
    if !boot_cfg.has_valid_ota_token() || boot_cfg.is_default_ota_token() {
        write_kcam_line(
            "[SECURITY] WARNING: no valid private OTA token configured; \
             POST /update and STA POST /setup are disabled (403).",
        );
    }

    let ssid = boot_cfg.network.wifi_ssid;
    let pass = boot_cfg.network.wifi_password;
    let effective_pass = match auth_mode {
        WifiAuthMode::Open => {
            write_kcam_line(
                "[SECURITY] WARNING: joining an Open Wi-Fi \
                 network (allow-open-wifi)",
            );
            ""
        }
        WifiAuthMode::WpaWpa2Personal => pass,
    };
    let _ = build_sta_config(ssid, effective_pass, None);
    (ssid, effective_pass)
}

/// Non-blocking single-byte read from the hardware UART0 RX FIFO via the
/// `esp-hal` PAC (active strictly inside Setup Mode).
#[cfg(target_arch = "xtensa")]
#[inline]
fn poll_uart0_rx_byte() -> Option<u8> {
    let uart0 = esp_hal::peripherals::UART0::regs();
    if uart0.status().read().rxfifo_cnt().bits() > 0 {
        Some(uart0.fifo().read().rxfifo_rd_byte().bits())
    } else {
        None
    }
}

/// Borrowed Ethernet RX token used by [`SetupApNetDevice`] when forwarding
/// non-DHCP/DNS frames (ARP, TCP Port 80, etc.) to `smoltcp`.
#[cfg(target_arch = "xtensa")]
struct SetupRxToken<'a> {
    data: &'a [u8],
}

#[cfg(target_arch = "xtensa")]
impl smoltcp::phy::RxToken for SetupRxToken<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.data)
    }
}

/// Layer-2 `smoltcp::phy::Device` wrapper active only in SoftAP Setup Mode.
///
/// Intercepts UDP DHCPv4 (port 67) and captive-portal DNS (port 53) packets
/// directly over the shared [`Esp32StaWifiDriver`] DMA ring while forwarding
/// ARP and TCP Port 80 traffic to the local Setup Mode `smoltcp::Interface`.
#[cfg(target_arch = "xtensa")]
struct SetupApNetDevice<'a> {
    driver: &'a mut FwWifiDriver,
    dhcp: DhcpServer,
    ap_mac: [u8; 6],
    ap_ip: [u8; 4],
    rx_buf: &'a mut [u8],
    tx_buf: &'a mut [u8],
    ip_id: u16,
    saw_activity: bool,
}

#[cfg(target_arch = "xtensa")]
impl SetupApNetDevice<'_> {
    fn take_activity(&mut self) -> bool {
        let had = self.saw_activity;
        self.saw_activity = false;
        had
    }
}

#[cfg(target_arch = "xtensa")]
impl smoltcp::phy::Device for SetupApNetDevice<'_> {
    type RxToken<'b>
        = SetupRxToken<'b>
    where
        Self: 'b;
    type TxToken<'b>
        = <FwWifiDriver as smoltcp::phy::Device>::TxToken<'b>
    where
        Self: 'b;

    fn receive(
        &mut self,
        timestamp: smoltcp::time::Instant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        use smoltcp::phy::RxToken as _;
        use smoltcp::phy::TxToken as _;

        loop {
            let mut rx_len = 0usize;
            {
                let (rx_tok, _tx_tok) = self.driver.receive(timestamp)?;
                rx_tok.consume(|frame| {
                    let copy_len = frame.len().min(self.rx_buf.len());
                    self.rx_buf[..copy_len].copy_from_slice(&frame[..copy_len]);
                    rx_len = copy_len;
                });
            }
            if rx_len == 0 {
                continue;
            }
            self.ip_id = self.ip_id.wrapping_add(1);
            match process_setup_l2_udp_frame(
                &self.rx_buf[..rx_len],
                self.ap_mac,
                self.ap_ip,
                &mut self.dhcp,
                self.ip_id,
                self.tx_buf,
            ) {
                SetupL2UdpAction::Reply(tx_len) => {
                    self.saw_activity = true;
                    if let Some(tx_tok) = self.driver.transmit(timestamp) {
                        tx_tok.consume(tx_len, |buf| {
                            buf.copy_from_slice(&self.tx_buf[..tx_len]);
                        });
                    }
                }
                SetupL2UdpAction::Drop => {}
                SetupL2UdpAction::PassToStack => {
                    let tx_tok = self.driver.transmit(timestamp)?;
                    return Some((
                        SetupRxToken {
                            data: &self.rx_buf[..rx_len],
                        },
                        tx_tok,
                    ));
                }
            }
        }
    }

    fn transmit(&mut self, timestamp: smoltcp::time::Instant) -> Option<Self::TxToken<'_>> {
        self.driver.transmit(timestamp)
    }

    fn capabilities(&self) -> smoltcp::phy::DeviceCapabilities {
        self.driver.capabilities()
    }
}

#[cfg(target_arch = "xtensa")]
#[derive(Debug, Clone, Copy, Default)]
struct SetupTcpWorkerState {
    req_len: usize,
    tx_off: usize,
    tx_len: usize,
    closing: bool,
    close_deadline_ms: u64,
    conn_active_ms: u64,
}

#[cfg(target_arch = "xtensa")]
#[inline(never)]
fn run_provisioning_ap_loop(
    net_device: &'static mut FwWifiDriver,
    hw_mac: [u8; 6],
    current_ssid: &str,
    had_saved_creds: bool,
    mut flash_adapter: EspFlashAdapter<'static>,
) -> ! {
    use esp_hal::delay::Delay;
    use esp_println::print;
    use esp_println::println;
    use klipper_cam_fw::parse_http_request;
    use smoltcp::iface::Config as IfaceConfig;
    use smoltcp::iface::Interface as NetInterface;
    use smoltcp::iface::SocketSet;
    use smoltcp::iface::SocketStorage;
    use smoltcp::socket::tcp::Socket as TcpSocket;
    use smoltcp::socket::tcp::SocketBuffer as TcpSocketBuffer;
    use smoltcp::socket::tcp::State as TcpState;
    use smoltcp::wire::EthernetAddress;
    use smoltcp::wire::HardwareAddress;
    use smoltcp::wire::IpAddress;
    use smoltcp::wire::IpCidr;

    const SETUP_TCP_COUNT: usize = 2;
    const SETUP_REBOOT_FLUSH_CAP_MS: u64 = 3_000;
    const RNG_DATA_REG: *const u32 = 0x3FF7_5144 as *const u32;

    let delay = Delay::new();
    phy_set_max_tx_power_qdbm(WIFI_MAX_TX_POWER_QDBM);

    let ap_cfg = ApConfig::for_setup_mac(hw_mac, 1);
    let mut ap_ssid_buf = [0u8; 32];
    let ap_ssid_len = ap_cfg.ssid_bytes().len().min(ap_ssid_buf.len());
    ap_ssid_buf[..ap_ssid_len].copy_from_slice(&ap_cfg.ssid_bytes()[..ap_ssid_len]);
    let ap_ssid = core::str::from_utf8(&ap_ssid_buf[..ap_ssid_len]).unwrap_or("KlipperCam-Setup");
    let mut scan_buf = [esp32_cam_wifi_mac::DiscoveredNetwork::empty();
        esp32_cam_wifi_mac::MAX_DISCOVERED_NETWORKS];
    let isr_rx_q = net_device
        .is_isr_rx_owned()
        .then_some(wifi_mac_isr_opt_in::raw_rx_queue());
    let mut scan_count = net_device
        .scan_nearby_networks_with_isr_rx(
            30,
            now_millis,
            feed_rtc_wdt,
            ap_ssid.as_bytes(),
            &mut scan_buf,
            isr_rx_q,
        )
        .unwrap_or(0);
    if let Err(err) = net_device.enter_ap_mode(ap_cfg) {
        println!(
            "[KLIPPER-CAM-RS] [SETUP] enter_ap_mode failed ({:?}); rebooting...",
            err
        );
        delay.delay_millis(20);
        quiesce_psram_and_software_reset();
    }

    println!(
        "[SETUP] SoftAP SSID: {} | IP: 192.168.4.1 | Web: http://192.168.4.1/setup | UART0 CLI ready (type 'help')",
        ap_ssid
    );

    let Some(PsramBuffers {
        p80_rx_bufs,
        p80_tx_bufs,
        p80_hdr_bufs,
        p80_resp_bufs,
        ..
    }) = PSRAM_BUFFERS.take()
    else {
        quiesce_psram_and_software_reset();
    };
    let [p80_rx0, p80_rx1, ..] = p80_rx_bufs;
    let [p80_tx0, p80_tx1, ..] = p80_tx_bufs;
    let [req_buf0, req_buf1, l2_rx_buf, l2_tx_buf, ..] = p80_hdr_bufs;
    let [resp_buf0, resp_buf1, ..] = p80_resp_bufs;
    let req_bufs: [&mut [u8]; SETUP_TCP_COUNT] = [req_buf0, req_buf1];
    let resp_bufs: [&mut [u8]; SETUP_TCP_COUNT] = [resp_buf0, resp_buf1];

    let mut setup_net = SetupApNetDevice {
        driver: net_device,
        dhcp: DhcpServer::new(),
        ap_mac: hw_mac,
        ap_ip: AP_IP,
        rx_buf: &mut l2_rx_buf[..1536],
        tx_buf: &mut l2_tx_buf[..1536],
        ip_id: 1,
        saw_activity: false,
    };

    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(hw_mac)));
    // JUSTIFICATION: Read ESP32 hardware RNG register for Setup Mode TCP ISN seed.
    // SAFETY: RNG_DATA_REG (`0x3FF7_5144`) is a valid read-only APB MMIO register.
    let hw_rng_lo = unsafe { core::ptr::read_volatile(RNG_DATA_REG) } as u64;
    // JUSTIFICATION: Read second 32-bit hardware RNG word for 64-bit smoltcp seed.
    // SAFETY: RNG_DATA_REG (`0x3FF7_5144`) is a valid read-only APB MMIO register.
    let hw_rng_hi = unsafe { core::ptr::read_volatile(RNG_DATA_REG) } as u64;
    let boot_us = esp_hal::time::Instant::now()
        .duration_since_epoch()
        .as_micros();
    iface_cfg.random_seed = ((hw_rng_hi << 32) | hw_rng_lo) ^ boot_us ^ 0x9E37_79B9_7F4A_7C15;

    let mut iface = NetInterface::new(iface_cfg, &mut setup_net, smol_now());
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(
            IpAddress::v4(AP_IP[0], AP_IP[1], AP_IP[2], AP_IP[3]),
            24,
        ));
    });

    let mut socket_storage = [SocketStorage::EMPTY; SETUP_TCP_COUNT];
    let mut sockets = SocketSet::new(&mut socket_storage[..]);
    let tcp_handles: [smoltcp::iface::SocketHandle; SETUP_TCP_COUNT] = [
        sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(p80_rx0),
            TcpSocketBuffer::new(p80_tx0),
        )),
        sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(p80_rx1),
            TcpSocketBuffer::new(p80_tx1),
        )),
    ];
    for &h in &tcp_handles {
        let sock = sockets.get_mut::<TcpSocket>(h);
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(None);
        sock.set_timeout(None);
        let _ = sock.listen(80);
    }

    let mut tcp_states = [SetupTcpWorkerState::default(); SETUP_TCP_COUNT];
    let mut uart_session = UartProvSession::new();
    let mut last_activity_ms = now_millis();
    let mut last_pwctrl_ms = last_activity_ms;
    let mut last_rf_diag_ms = last_activity_ms;
    let mut pending_reboot_at_ms: Option<u64> = None;

    loop {
        feed_rtc_wdt();
        let now_u64 = now_millis();
        let now = smoltcp::time::Instant::from_millis(now_u64 as i64);

        let _ = poll_net_device(setup_net.driver, now_u64);
        let _ = iface.poll(now, &mut setup_net, &mut sockets);
        setup_net.driver.flush_tx_burst();
        if setup_net.take_activity() {
            last_activity_ms = now_u64;
        }
        let ap_act = setup_net.driver.ap_last_activity_ms();
        if ap_act > last_activity_ms {
            last_activity_ms = ap_act;
        }
        if now_u64.saturating_sub(last_pwctrl_ms) >= 1_000 {
            last_pwctrl_ms = now_u64;
            phy_run_tx_pwctrl_bg();
        }

        for idx in 0..SETUP_TCP_COUNT {
            let sock = sockets.get_mut::<TcpSocket>(tcp_handles[idx]);
            let st = &mut tcp_states[idx];

            if !sock.is_open() {
                if matches!(sock.state(), TcpState::TimeWait) {
                    sock.recycle_silent();
                }
                *st = SetupTcpWorkerState::default();
                sock.set_ack_delay(None);
                sock.set_timeout(None);
                let _ = sock.listen(80);
                continue;
            }

            if sock.is_active() {
                if st.conn_active_ms == 0 {
                    st.conn_active_ms = now_u64;
                }
            } else {
                st.conn_active_ms = 0;
            }

            if st.closing {
                let done = matches!(sock.state(), TcpState::TimeWait | TcpState::Closed);
                if !sock.is_active() || done || now_u64 >= st.close_deadline_ms {
                    if done {
                        sock.recycle_silent();
                    } else {
                        sock.abort();
                    }
                    *st = SetupTcpWorkerState::default();
                }
            } else if st.tx_len > 0 {
                let peer_gone = !sock.is_active()
                    || !sock.may_send()
                    || matches!(
                        sock.state(),
                        TcpState::Closing
                            | TcpState::LastAck
                            | TcpState::TimeWait
                            | TcpState::Closed
                    )
                    || now_u64 >= st.close_deadline_ms;
                if peer_gone {
                    sock.abort();
                    *st = SetupTcpWorkerState::default();
                } else if st.tx_off < st.tx_len {
                    if sock.can_send() {
                        if let Ok(sent) = sock.send_slice(&resp_bufs[idx][st.tx_off..st.tx_len]) {
                            if sent > 0 {
                                st.tx_off += sent;
                                st.close_deadline_ms = now_u64.saturating_add(3_000);
                            }
                        }
                    }
                } else if sock.send_queue() == 0 {
                    sock.close();
                    st.closing = true;
                    st.close_deadline_ms = now_u64.saturating_add(1_500);
                }
            } else {
                if sock.can_recv() {
                    last_activity_ms = now_u64;
                    let avail = req_bufs[idx].len().saturating_sub(st.req_len);
                    if avail > 0 {
                        if let Ok(n) =
                            sock.recv_slice(&mut req_bufs[idx][st.req_len..st.req_len + avail])
                        {
                            st.req_len += n;
                        }
                    }
                    let peer_closed_rx = matches!(sock.state(), TcpState::CloseWait);
                    let mut req_complete = false;
                    let mut too_large = false;
                    if let Ok(parsed) = parse_http_request(&req_bufs[idx][..st.req_len]) {
                        let needed_body = parsed.content_length.unwrap_or(0);
                        let hdr_bytes = st.req_len.saturating_sub(parsed.body.len());
                        if hdr_bytes.saturating_add(needed_body) > req_bufs[idx].len() {
                            too_large = true;
                            req_complete = true;
                        } else if parsed.body.len() >= needed_body || peer_closed_rx {
                            req_complete = true;
                        }
                    } else if st.req_len >= req_bufs[idx].len() || peer_closed_rx {
                        req_complete = true;
                    }

                    if req_complete {
                        let resp_len = if too_large {
                            write_http_error(
                                resp_bufs[idx],
                                413,
                                "Content Too Large",
                                "Setup request exceeds buffer capacity\n",
                                false,
                            )
                            .map(|b| b.len())
                            .unwrap_or(0)
                        } else {
                            match handle_setup_http_request(
                                &req_bufs[idx][..st.req_len],
                                &hw_mac,
                                ap_ssid,
                                current_ssid,
                                resp_bufs[idx],
                            ) {
                                SetupHttpOutcome::Responded(n) => n,
                                SetupHttpOutcome::ScanRequested { refresh } => {
                                    if refresh || scan_count == 0 {
                                        let isr_rx_q = setup_net
                                            .driver
                                            .is_isr_rx_owned()
                                            .then_some(wifi_mac_isr_opt_in::raw_rx_queue());
                                        if let Ok(n) =
                                            setup_net.driver.scan_nearby_networks_with_isr_rx(
                                                30,
                                                now_millis,
                                                feed_rtc_wdt,
                                                ap_ssid.as_bytes(),
                                                &mut scan_buf,
                                                isr_rx_q,
                                            )
                                        {
                                            scan_count = n;
                                        }
                                    }
                                    let mut entries = [WifiScanEntry {
                                        ssid: "",
                                        rssi: -127,
                                        channel: 0,
                                        encrypted: false,
                                    };
                                        esp32_cam_wifi_mac::MAX_DISCOVERED_NETWORKS];
                                    let mut entry_count = 0usize;
                                    for net in scan_buf.iter().take(
                                        scan_count.min(esp32_cam_wifi_mac::MAX_DISCOVERED_NETWORKS),
                                    ) {
                                        if let Some(ssid) = net.ssid_str() {
                                            if !ssid.is_empty() {
                                                entries[entry_count] = WifiScanEntry {
                                                    ssid,
                                                    rssi: net.rssi,
                                                    channel: net.channel,
                                                    encrypted: net.encrypted,
                                                };
                                                entry_count += 1;
                                            }
                                        }
                                    }
                                    write_setup_scan_json(&entries[..entry_count], resp_bufs[idx])
                                        .unwrap_or(0)
                                }
                                SetupHttpOutcome::SavedAndReboot { resp_len, config } => {
                                    match ProvStore::save(&mut flash_adapter, &config) {
                                        Ok(seq) => {
                                            println!(
                                                "[SETUP] Provisioned config saved to flash \
                                                 (seq={}); rebooting after HTTP flush...",
                                                seq
                                            );
                                            if pending_reboot_at_ms.is_none() {
                                                pending_reboot_at_ms = Some(now_u64);
                                            }
                                            resp_len
                                        }
                                        Err(err) => {
                                            println!(
                                                "[SETUP] Flash save failed ({:?}); returning 500",
                                                err
                                            );
                                            write_http_error(
                                                resp_bufs[idx],
                                                500,
                                                "Internal Server Error",
                                                "Failed to save provisioning config to flash\n",
                                                false,
                                            )
                                            .map(|b| b.len())
                                            .unwrap_or(0)
                                        }
                                    }
                                }
                            }
                        };
                        st.req_len = 0;
                        if resp_len > 0 {
                            st.tx_len = resp_len;
                            st.tx_off = 0;
                            st.close_deadline_ms = now_u64.saturating_add(3_000);
                            if sock.can_send() {
                                if let Ok(sent) = sock.send_slice(&resp_bufs[idx][..st.tx_len]) {
                                    st.tx_off += sent;
                                }
                            }
                        } else {
                            sock.close();
                            st.closing = true;
                            st.close_deadline_ms = now_u64.saturating_add(1_500);
                        }
                    }
                }

                if st.tx_len == 0 && !st.closing {
                    let idle_or_half_closed = (st.conn_active_ms > 0
                        && now_u64.saturating_sub(st.conn_active_ms) > 5_000)
                        || (matches!(sock.state(), TcpState::CloseWait) && !sock.can_recv());
                    if idle_or_half_closed {
                        sock.abort();
                        *st = SetupTcpWorkerState::default();
                    }
                }
            }
        }

        if let Some(sched_ms) = pending_reboot_at_ms {
            let all_flushed = (0..SETUP_TCP_COUNT).all(|i| {
                tcp_states[i].tx_off >= tcp_states[i].tx_len
                    && sockets.get_mut::<TcpSocket>(tcp_handles[i]).send_queue() == 0
            });
            if all_flushed || now_u64.saturating_sub(sched_ms) >= SETUP_REBOOT_FLUSH_CAP_MS {
                let _ = poll_net_device(setup_net.driver, now_millis());
                let _ = iface.poll(smol_now(), &mut setup_net, &mut sockets);
                setup_net.driver.flush_tx_burst();
                feed_rtc_wdt();
                delay.delay_millis(150);
                setup_net.driver.exit_ap_mode();
                println!("[SETUP] Rebooting into Wi-Fi STA mode...");
                quiesce_psram_and_software_reset();
            }
        }

        // Setup-Mode-only non-blocking UART0 CLI fallback.
        let mut drained = 0usize;
        while drained < 64 {
            let Some(byte) = poll_uart0_rx_byte() else {
                break;
            };
            drained += 1;
            last_activity_ms = now_u64;
            match uart_session.feed_byte(byte, &hw_mac, ap_ssid) {
                UartProvAction::None => {}
                UartProvAction::Reply(reply) => {
                    print!("{}", reply.as_str());
                }
                UartProvAction::SaveAndReboot(cfg) => {
                    match ProvStore::save(&mut flash_adapter, &cfg) {
                        Ok(seq) => {
                            println!(
                                "[SETUP] Provisioned config saved via UART0 (seq={}); rebooting...",
                                seq
                            );
                            feed_rtc_wdt();
                            delay.delay_millis(100);
                            setup_net.driver.exit_ap_mode();
                            quiesce_psram_and_software_reset();
                        }
                        Err(err) => {
                            println!("ERR: flash save failed ({:?})", err);
                        }
                    }
                }
                UartProvAction::Reboot => {
                    println!("[SETUP] Rebooting via UART0 command...");
                    feed_rtc_wdt();
                    delay.delay_millis(100);
                    setup_net.driver.exit_ap_mode();
                    quiesce_psram_and_software_reset();
                }
            }
        }

        let assoc_clients = setup_net.driver.ap_associated_clients();
        if now_u64.saturating_sub(last_rf_diag_ms) >= 15_000 {
            last_rf_diag_ms = now_u64;
            if let Some(st) = setup_net.driver.ap_stats() {
                // JUSTIFICATION: Read diagnostic breadcrumb written on SoftAP fallback.
                // SAFETY: `RTC_CNTL_STORE7_REG` is a valid read/write RTC MMIO register.
                let raw7 = unsafe { core::ptr::read_volatile(RTC_CNTL_STORE7_REG) };
                let bc_stage = raw7 & 0xFF;
                let bc_st = (raw7 >> 8) & 0xFF;
                let bc_rst = (raw7 >> 16) & 0x0F;
                let bc_err = (raw7 >> 20) & 0x0F;
                println!(
                    "[SETUP][RF] bcn_ok={} bcn_err={} prb_rx={} prb_tx_ok={} \
                     prb_tx_err={} rx={} clients={} last_err={:?} \
                     bc_s={} bc_st={} bc_e={} bc_r={}",
                    st.beacons_ok,
                    st.beacons_err,
                    st.probe_req_rx,
                    st.probe_resp_ok,
                    st.probe_resp_err,
                    st.rx_frames,
                    assoc_clients,
                    st.last_tx_err,
                    bc_stage,
                    bc_st,
                    bc_err,
                    bc_rst
                );
            }
        }
        if pending_reboot_at_ms.is_none()
            && should_retry_sta_after_ap_idle(
                had_saved_creds,
                assoc_clients,
                now_u64,
                last_activity_ms,
            )
        {
            println!(
                "[SETUP] SoftAP fallback idle for {}s with 0 clients; rebooting to retry STA...",
                AP_FALLBACK_IDLE_RETRY_MS / 1000
            );
            feed_rtc_wdt();
            delay.delay_millis(100);
            setup_net.driver.exit_ap_mode();
            quiesce_psram_and_software_reset();
        }

        if iface.poll_delay(smol_now(), &sockets) != Some(smoltcp::time::Duration::ZERO) {
            delay.delay_millis(1);
        }
    }
}

#[cfg(target_arch = "xtensa")]
#[cfg_attr(target_arch = "xtensa", link_section = ".hot.text")]
fn sync_wifi_fw_stats(net_device: &mut FwWifiDriver) {
    FW_STATS.update_wifi_tx_stats(
        u32::from(net_device.sta_tx_rate_mbps_x2()),
        net_device.sta_tx_primary_ok(),
        net_device.sta_tx_fallback_ok(),
    );
    let (a_part, a_miss) = net_device.ampdu_ext_diag();
    let a_probe = net_device.ampdu_probe_diag();
    FW_STATS.update_ampdu_stats(net_device.ampdu_diag());
    FW_STATS.update_ampdu_fail_buckets(net_device.ampdu_fail_buckets());
    FW_STATS.update_ampdu_probe(klipper_cam_fw::telemetry::AmpduProbeTelemetry {
        partial_ba: a_part,
        hw_ba_miss: a_miss,
        ap_ht_cap: u32::from(a_probe.ap_ht_cap),
        ap_ht_ampdu: u32::from(a_probe.ap_ht_ampdu),
        max_sub: u32::from(a_probe.max_subframes),
        delims: u32::from(a_probe.empty_delims),
        ack_st_mask: u32::from(a_probe.ack_fail_mask),
        ack_st_last: u32::from(a_probe.ack_fail_last),
        ok_le4: a_probe.ok_le4,
        ok_gt4: a_probe.ok_gt4,
        noba_le4: a_probe.noba_le4,
        noba_gt4: a_probe.noba_gt4,
        rts_ok: a_probe.adapt.rts_ok,
        rts_no_cts: a_probe.adapt.rts_no_cts,
        rts_no_ba: a_probe.adapt.rts_no_ba,
        direct_ok: a_probe.adapt.direct_ok,
        direct_no_ba: a_probe.adapt.direct_no_ba,
        rts_sel: u32::from(a_probe.rts_selected),
        be_aifsn: u32::from(a_probe.be_edca.aifsn),
        be_cw_min: u32::from(a_probe.be_edca.cw_min),
        be_cw: u32::from(a_probe.be_cw),
        burst_mcs: a_probe.burst_mcs.map_or(999, u32::from),
    });
    FW_STATS.update_mac_hw(net_device.mac_hw_stats());
    let irq = &esp32_cam_wifi_mac::irq::WIFI_IRQ_NOTIFY;
    FW_STATS.update_wifi_rx_recycle_err(irq.rx_recycle_errors());
    FW_STATS.update_wifi_rx_irq_diags(irq.raw_rx_overflows(), irq.rx_reload_timeouts());
    FW_STATS.update_wifi_rx_eth_drops(net_device.rx_dropped_overflow());
    FW_STATS.update_wifi_rx_ring_heals(irq.rx_skipped_heads(), irq.rx_services());
    if let Some(diag) = net_device.take_last_tx_hw_fault_diag() {
        FW_STATS.update_tx_err_diag(diag);
    }
    FW_STATS.update_tx_global_reset(net_device.tx_global_resets());
}

// DEVIATION R8-8: Xtensa-only zero-copy Port 80 snapshot sender uses target_arch conditional compilation while host and Xtensa targets both run Clippy -D warnings. Approved by user on 2026-12-14.
#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn tcp_socket_close(s: &mut smoltcp::socket::tcp::Socket<'_>) {
    s.close();
}

#[cfg(target_arch = "xtensa")]
#[cfg_attr(target_arch = "xtensa", link_section = ".hot.text")]
fn close_p80_after_enqueue(
    sock80: &mut smoltcp::socket::tcp::Socket<'_>,
    st: &mut Port80WorkerState,
    ctx: KeepAliveContext,
) {
    if should_close_p80_after_enqueue(&P80_KEEP_ALIVE_POLICY, ctx, st.tx_off, st.tx_len)
        .unwrap_or(false)
    {
        tcp_socket_close(sock80);
        st.closing = true;
        st.keep_alive.mark_closing();
    }
}

#[cfg(target_arch = "xtensa")]
#[cfg_attr(target_arch = "xtensa", link_section = ".hot.text")]
#[allow(clippy::too_many_arguments)]
fn start_p80_zero_copy_snapshot_req<F: FrameSource>(
    runtime: &mut FirmwareRuntime<'static>,
    frame_src: &mut F,
    sock80: &mut smoltcp::socket::tcp::Socket<'_>,
    idx: usize,
    st: &mut Port80WorkerState,
    p80: &mut P80SharedState,
    resp_buf: &mut [u8],
    snap_pin_slot: &mut Option<F::Pin>,
    req: &klipper_cam_fw::HttpRequest<'_>,
    ka_ctx: HttpKeepAliveContext,
    now_u64: u64,
) {
    let snap_tok = frame_src.pin_latest_snapshot_slot();
    let jpeg_len = F::pin_info(&snap_tok).len;
    let mut keep_pin = false;
    match runtime.server.write_snapshot_headers_with_keep_alive(
        jpeg_len,
        req,
        &mut st.keep_alive,
        ka_ctx,
        resp_buf,
    ) {
        Ok(reply) => {
            let hdr_len = reply.bytes.len();
            runtime.on_http_request_served_status(200);
            st.arm_snapshot_tx_keep_alive(hdr_len, jpeg_len, now_u64);
            let sporadic =
                select_p80_snapshot_pacing(p80.p81_streaming, p80.last_snapshot_start_ms, now_u64)
                    .0
                    < TCP_MAX_INFLIGHT_BYTES;
            let bit = 1u8 << idx;
            p80.snap_sporadic_mask &= !bit;
            if sporadic {
                p80.snap_sporadic_mask |= bit;
            }
            p80.last_snapshot_start_ms = now_u64;
            if !(sporadic
                && should_yield_sporadic_p80_to_p81(p80.p81_tx_busy, st.tx_started_ms, now_u64))
            {
                if let Some(plan) = select_fair_p80_p81_burst(
                    p80.last_burst_turn,
                    true,
                    sporadic && p80.p81_tx_busy,
                    sporadic,
                ) {
                    if plan.turn == BurstTurn::Port80 {
                        enqueue_hdr_and_payload_zero_copy(
                            sock80,
                            reply.bytes,
                            frame_src.slot_bytes(&snap_tok),
                            &mut st.tx_off,
                            plan.max_inflight_bytes,
                            plan.chunk_bytes,
                        );
                        p80.last_burst_turn = BurstTurn::Port80;
                    }
                }
            }
            st.last_send_queue = sock80.send_queue();
            keep_pin = st.tx_off < st.tx_len;
        }
        Err(_) => {
            close_preempted_p80_victim(sock80, st, now_u64, core::marker::PhantomData::<F>);
        }
    }
    if keep_pin {
        *snap_pin_slot = Some(snap_tok);
    } else {
        p80.last_snapshot_start_ms = now_u64;
        frame_src.unpin_slot(snap_tok);
    }
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn start_p80_zero_copy_snapshot_deferred<F: FrameSource>(
    runtime: &mut FirmwareRuntime<'static>,
    frame_src: &mut F,
    sock80: &mut smoltcp::socket::tcp::Socket<'_>,
    idx: usize,
    st: &mut Port80WorkerState,
    p80: &mut P80SharedState,
    resp_buf: &mut [u8],
    snap_pin_slot: &mut Option<F::Pin>,
    planned: ResponseConnection,
    ka_ctx: HttpKeepAliveContext,
    now_u64: u64,
) {
    let snap_tok = frame_src.pin_latest_snapshot_slot();
    let jpeg_len = F::pin_info(&snap_tok).len;
    let reboot_scheduled = runtime.server.is_reboot_scheduled();
    let effective = if ka_ctx.policy.is_saturated(ka_ctx.active_p80_sockets) || reboot_scheduled {
        ResponseConnection::Close
    } else {
        planned
    };
    let mut keep_pin = false;
    let mut committed = false;
    if let Ok(hdr) = write_snapshot_headers_with_connection(
        jpeg_len,
        runtime.server.cors_allow_origin(),
        effective,
        resp_buf,
    ) {
        let hdr_len = hdr.len();
        if st
            .keep_alive
            .commit_response(200, effective, reboot_scheduled, now_u64)
            .is_ok()
        {
            committed = true;
            runtime.on_http_request_served_status(200);
            st.arm_snapshot_tx_keep_alive(hdr_len, jpeg_len, now_u64);
            let sporadic =
                select_p80_snapshot_pacing(p80.p81_streaming, p80.last_snapshot_start_ms, now_u64)
                    .0
                    < TCP_MAX_INFLIGHT_BYTES;
            let bit = 1u8 << idx;
            p80.snap_sporadic_mask &= !bit;
            if sporadic {
                p80.snap_sporadic_mask |= bit;
            }
            p80.last_snapshot_start_ms = now_u64;
            if !(sporadic
                && should_yield_sporadic_p80_to_p81(p80.p81_tx_busy, st.tx_started_ms, now_u64))
            {
                if let Some(plan) = select_fair_p80_p81_burst(
                    p80.last_burst_turn,
                    true,
                    sporadic && p80.p81_tx_busy,
                    sporadic,
                ) {
                    if plan.turn == BurstTurn::Port80 {
                        enqueue_hdr_and_payload_zero_copy(
                            sock80,
                            hdr,
                            frame_src.slot_bytes(&snap_tok),
                            &mut st.tx_off,
                            plan.max_inflight_bytes,
                            plan.chunk_bytes,
                        );
                        p80.last_burst_turn = BurstTurn::Port80;
                    }
                }
            }
            st.last_send_queue = sock80.send_queue();
            keep_pin = st.tx_off < st.tx_len;
        }
    }
    if !committed {
        close_preempted_p80_victim(sock80, st, now_u64, core::marker::PhantomData::<F>);
    }
    if keep_pin {
        *snap_pin_slot = Some(snap_tok);
    } else {
        if committed {
            p80.last_snapshot_start_ms = now_u64;
        }
        frame_src.unpin_slot(snap_tok);
    }
}

#[cfg(target_arch = "xtensa")]
struct WifiSupervisorState {
    mac: [u8; 6],
    ssid: &'static str,
    pass: &'static str,
    ip_mode: IpMode,
    is_static_mode: bool,
    current_bssid: Option<[u8; 6]>,
    was_connected: bool,
    ip_configured: bool,
    current_ip_octets: Option<[u8; 4]>,
    current_gw_octets: Option<[u8; 4]>,
    static_ip_arp_pending: bool,
    connect_ms: u64,
    last_ip_acquired_ms: u64,
    last_dhcp_wait_diag_ms: u64,
    last_wifi_connected_ms: u64,
    last_reconnect_attempt_ms: u64,
    last_heartbeat_ms: u64,
    last_arp_announce_ms: u64,
    last_mac_hw_ms: u64,
    last_pwctrl_ms: u64,
    last_rollback_retry_ms: u64,
    weak_link_timer: klipper_cam_fw::WeakLinkTimer,
    roam_rssi_ewma_x16: Option<i16>,
    last_roam_check_ms: u64,
    last_roam_scan_ms: Option<u64>,
    roam_backoff: klipper_cam_fw::RoamBackoff,
    roam_scan: IncrementalRoamScan,
    addba_budget: klipper_cam_fw::AddbaBudget,
    last_addba_err_log_ms: u64,
    last_logged_addba_st: Option<u16>,
    last_logged_ba_active: bool,
    last_logged_a_fail: u32,
    has_logged_ampdu: bool,
    last_ampdu_log_ms: u64,
}

#[cfg(target_arch = "xtensa")]
struct P80SharedState {
    ota_active_owner: Option<usize>,
    ota_session: Option<klipper_cam_fw::OtaWriteSession>,
    reboot_scheduled_at_ms: Option<u64>,
    post_snapshot_refresh_at_ms: Option<u64>,
    last_snapshot_start_ms: u64,
    p81_streaming: bool,
    p81_tx_busy: bool,
    last_burst_turn: BurstTurn,
    snap_sporadic_mask: u8,
    free_psram_bytes: u32,
    core1_stack_base: *const u8,
    core1_stack_len: usize,
    core1_hwm_cache: StackHwmCache,
}

#[cfg(target_arch = "xtensa")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum OtaStartOutcome {
    NotOta,
    WaitingHeaderBody,
    StartedFlashOp,
    RepliedError,
    AbortedEarly,
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn confirm_static_ip_if_pending(
    runtime: &mut FirmwareRuntime<'static>,
    wifi: &mut WifiSupervisorState,
) {
    if wifi.static_ip_arp_pending {
        if let Some(ip_octets) = wifi.current_ip_octets {
            runtime.on_wifi_ip_confirmed(Ipv4Addr::new(
                ip_octets[0],
                ip_octets[1],
                ip_octets[2],
                ip_octets[3],
            ));
        }
        wifi.static_ip_arp_pending = false;
    }
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn abort_p80_socket_reset(
    sock80: &mut smoltcp::socket::tcp::Socket<'_>,
    st: &mut Port80WorkerState,
) {
    sock80.abort();
    *st = Port80WorkerState::default();
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn arm_p80_reply_and_enqueue(
    sock80: &mut smoltcp::socket::tcp::Socket<'_>,
    st: &mut Port80WorkerState,
    resp_buf: &[u8],
    resp_len: Option<usize>,
    now_u64: u64,
) -> bool {
    if let Some(len) = resp_len {
        st.keep_alive.mark_closing();
        st.arm_tx(len, now_u64);
        enqueue_tcp_sliding_window(sock80, resp_buf, &mut st.tx_off, st.tx_len);
        st.last_send_queue = sock80.send_queue();
        false
    } else {
        abort_p80_socket_reset(sock80, st);
        true
    }
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn reply_p80_http_error_or_abort(
    sock80: &mut smoltcp::socket::tcp::Socket<'_>,
    st: &mut Port80WorkerState,
    resp_buf: &mut [u8],
    status: u16,
    reason: &str,
    body: &str,
    now_u64: u64,
) -> bool {
    let resp_len = write_http_error(resp_buf, status, reason, body, false)
        .ok()
        .map(|b| b.len());
    arm_p80_reply_and_enqueue(sock80, st, resp_buf, resp_len, now_u64)
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn reply_p80_ota_error_or_abort(
    sock80: &mut smoltcp::socket::tcp::Socket<'_>,
    st: &mut Port80WorkerState,
    resp_buf: &mut [u8],
    err: klipper_cam_fw::OtaError,
    now_u64: u64,
) -> bool {
    let resp_len = klipper_cam_fw::http::write_ota_error_response(err, resp_buf)
        .ok()
        .map(|b| b.len());
    arm_p80_reply_and_enqueue(sock80, st, resp_buf, resp_len, now_u64)
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
#[allow(clippy::too_many_arguments)]
fn teardown_p80_socket<F: FrameSource>(
    sock80: &mut smoltcp::socket::tcp::Socket<'_>,
    idx: usize,
    st: &mut Port80WorkerState,
    p80: &mut P80SharedState,
    snap_pin: &mut Option<F::Pin>,
    frame_src: &mut F,
    now_u64: u64,
    finished_cleanly: bool,
    relisten: bool,
) {
    if st.is_snapshot {
        p80.last_snapshot_start_ms = now_u64;
        if p80.post_snapshot_refresh_at_ms.is_none() {
            p80.post_snapshot_refresh_at_ms = Some(now_u64.saturating_add(50));
        }
    }
    if finished_cleanly {
        sock80.recycle_silent();
    } else if !relisten {
        sock80.abort();
    }
    if p80.ota_active_owner == Some(idx) {
        p80.ota_active_owner = None;
        p80.ota_session = None;
    }
    if let Some(tok) = snap_pin.take() {
        frame_src.unpin_slot(tok);
    }
    p80.snap_sporadic_mask &= !(1u8 << (idx & 7));
    *st = Port80WorkerState::default();
    if relisten {
        sock80.set_ack_delay(None);
        sock80.set_timeout(None);
        sock80.set_keep_alive(Some(smoltcp::time::Duration::from_millis(2_000)));
        let _ = sock80.listen(80);
    }
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn close_preempted_p80_victim<F: FrameSource>(
    sock80: &mut smoltcp::socket::tcp::Socket<'_>,
    st: &mut Port80WorkerState,
    now_u64: u64,
    _marker: core::marker::PhantomData<F>,
) {
    st.req_len = 0;
    tcp_socket_close(sock80);
    st.enter_closing(now_u64);
    st.keep_alive.mark_closing();
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".hot.text")]
fn try_preempt_idle_p80_victim<F: FrameSource>(
    sockets: &mut smoltcp::iface::SocketSet<'_>,
    tcp80_handles: &[smoltcp::iface::SocketHandle; PORT80_SOCKET_COUNT],
    p80_states: &mut [Port80WorkerState; PORT80_SOCKET_COUNT],
    p80_snap_pins: &mut [Option<F::Pin>; PORT80_SOCKET_COUNT],
    frame_src: &mut F,
    ka_ctx: HttpKeepAliveContext,
    now_u64: u64,
) -> bool {
    // Anchor unified Zone 1 span to `0x400d0020..0x400dc259` so `poll_net_burst`
    // (`0x400d8104`) and `poll_net_device` (`0x400d8974`) stay at `+0 B`.
    let _ = core::hint::black_box(P81_PIPELINE_LOW_WATER_BYTES);
    let _ = core::hint::black_box(TCP_MAX_INFLIGHT_BYTES);
    let mut ka_conns = [KeepAliveConnState::EMPTY; PORT80_SOCKET_COUNT];
    let mut ka_rx_lens = [0usize; PORT80_SOCKET_COUNT];
    let limit = core::hint::black_box(PORT80_SOCKET_COUNT).min(PORT80_SOCKET_COUNT);
    for i in 0..limit {
        ka_conns[i] = p80_states[i].keep_alive;
        ka_rx_lens[i] = p80_states[i].req_len;
    }
    type PreemptVictimSelector = fn(
        &[KeepAliveConnState],
        &[usize],
        HttpKeepAliveContext,
    ) -> Result<Option<usize>, klipper_cam_fw::HttpError>;
    let select_victim: PreemptVictimSelector = select_preemption_victim;
    if let Ok(Some(victim_idx)) =
        core::hint::black_box(select_victim)(&ka_conns, &ka_rx_lens, ka_ctx)
    {
        if victim_idx < PORT80_SOCKET_COUNT {
            let st = &mut p80_states[victim_idx];
            if !st.closing && st.tx_len == 0 && !st.ota_streaming && st.fresh_snap_wait.is_none() {
                if let Some(tok) = p80_snap_pins[victim_idx].take() {
                    frame_src.unpin_slot(tok);
                }
                close_preempted_p80_victim(
                    sockets.get_mut::<smoltcp::socket::tcp::Socket>(tcp80_handles[victim_idx]),
                    st,
                    now_u64,
                    core::marker::PhantomData::<F>,
                );
                return true;
            }
        }
    }
    false
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
fn abort_ota_with_error(
    sock80: &mut smoltcp::socket::tcp::Socket<'_>,
    st: &mut Port80WorkerState,
    p80: &mut P80SharedState,
    resp_buf: &mut [u8],
    err: klipper_cam_fw::OtaError,
) -> Option<(usize, u16)> {
    p80.ota_session = None;
    p80.ota_active_owner = None;
    st.ota_streaming = false;
    if let Ok(r) = klipper_cam_fw::http::write_ota_error_response(err, resp_buf) {
        let st_code = klipper_cam_fw::extract_http_status_code(r).unwrap_or(500);
        Some((r.len(), st_code))
    } else {
        abort_p80_socket_reset(sock80, st);
        None
    }
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn abort_ota_with_503(
    sock80: &mut smoltcp::socket::tcp::Socket<'_>,
    st: &mut Port80WorkerState,
    p80: &mut P80SharedState,
    resp_buf: &mut [u8],
) -> Option<(usize, u16)> {
    p80.ota_session = None;
    p80.ota_active_owner = None;
    st.ota_streaming = false;
    if let Ok(r) = write_http_error(
        resp_buf,
        503,
        "Service Unavailable",
        "503 Camera core busy; retry OTA\n",
        false,
    ) {
        Some((r.len(), 503))
    } else {
        abort_p80_socket_reset(sock80, st);
        None
    }
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
#[allow(clippy::too_many_arguments)]
fn step_p80_ota_streaming(
    sock80: &mut smoltcp::socket::tcp::Socket<'_>,
    st: &mut Port80WorkerState,
    hdr_buf: &mut [u8],
    resp_buf: &mut [u8],
    p80: &mut P80SharedState,
    runtime: &mut FirmwareRuntime<'static>,
    wifi: &mut WifiSupervisorState,
    flash_adapter: &mut EspFlashAdapter<'static>,
    now_u64: u64,
) -> bool {
    use smoltcp::socket::tcp::State as TcpState;

    let mut did_flash_op = false;
    if st.ota_stage_off == st.ota_stage_len
        && st.ota_total_received < st.ota_expected_len
        && sock80.can_recv()
    {
        let rem = st.ota_expected_len - st.ota_total_received;
        let cap = hdr_buf.len().min(rem);
        if cap > 0 {
            if let Ok(n) = sock80.recv_slice(&mut hdr_buf[..cap]) {
                if n > 0 {
                    st.ota_stage_off = 0;
                    st.ota_stage_len = n;
                    st.ota_total_received += n;
                    st.req_started_ms = now_u64;
                }
            }
        }
    }

    let mut ota_reply_len: Option<(usize, u16)> = None;
    if p80.ota_session.is_some() {
        if st.ota_stage_off < st.ota_stage_len {
            let take = (st.ota_stage_len - st.ota_stage_off).min(klipper_cam_fw::OTA_CHUNK_SIZE);
            if let Ok(guard) = klipper_cam_fw::Core1PauseGuard::new(&XtensaCore1Park) {
                let step_res = if let Some(ref mut sess) = p80.ota_session {
                    if sess.needs_erase_for(take) {
                        sess.erase_next_sector(flash_adapter).map(|_| 0usize)
                    } else {
                        sess.write_chunk(
                            flash_adapter,
                            &hdr_buf[st.ota_stage_off..st.ota_stage_off + take],
                        )
                        .map(|()| take)
                    }
                } else {
                    Err(klipper_cam_fw::OtaError::RollbackStateInvalid)
                };
                match (step_res, guard.resume()) {
                    (Ok(consumed), Ok(())) => {
                        st.ota_stage_off += consumed;
                        st.req_started_ms = now_u64;
                        did_flash_op = true;
                    }
                    (Err(err), _) | (Ok(_), Err(err)) => {
                        ota_reply_len = abort_ota_with_error(sock80, st, p80, resp_buf, err);
                    }
                }
            } else {
                log_core1_pause_timeout("aborting OTA step");
                ota_reply_len = abort_ota_with_503(sock80, st, p80, resp_buf);
            }
        } else if st.ota_total_received == st.ota_expected_len {
            let verified = p80.ota_session.as_ref().is_some_and(|s| s.is_verified());
            if !verified {
                if let Ok(guard) = klipper_cam_fw::Core1PauseGuard::new(&XtensaCore1Park) {
                    let vres = match p80.ota_session.as_mut() {
                        Some(sess) => sess.step_verify(flash_adapter),
                        None => Err(klipper_cam_fw::OtaError::RollbackStateInvalid),
                    };
                    match (vres, guard.resume()) {
                        (Ok(_), Ok(())) => {
                            st.req_started_ms = now_u64;
                            did_flash_op = true;
                        }
                        (Err(err), _) | (Ok(_), Err(err)) => {
                            ota_reply_len = abort_ota_with_error(sock80, st, p80, resp_buf, err);
                        }
                    }
                } else {
                    ota_reply_len = abort_ota_with_503(sock80, st, p80, resp_buf);
                }
            } else if let Some(finished_sess) = p80.ota_session.take() {
                if let Ok(outer_guard) = klipper_cam_fw::Core1PauseGuard::new(&XtensaCore1Park) {
                    let target_slot = finished_sess.target_slot();
                    let fin_res =
                        finished_sess.finish(&mut runtime.server.ota_manager, flash_adapter);
                    p80.ota_active_owner = None;
                    st.ota_streaming = false;
                    match fin_res {
                        Ok(_) => {
                            if let Ok(r) = runtime.server.complete_ota_session_response(
                                st.ota_expected_len,
                                target_slot,
                                resp_buf,
                            ) {
                                ota_reply_len = Some((r.len(), 200));
                            } else {
                                tcp_socket_close(sock80);
                                st.enter_closing(now_u64);
                            }
                            if runtime.server.is_reboot_scheduled() {
                                // M-019: Keep Core 1 parked across TX flush & reset.
                                core::mem::forget(outer_guard);
                                if p80.reboot_scheduled_at_ms.is_none() {
                                    p80.reboot_scheduled_at_ms = Some(now_u64);
                                }
                            } else if outer_guard.resume().is_err() {
                                log_core1_resume_timeout(" after OTA");
                            }
                        }
                        Err(err) => {
                            if outer_guard.resume().is_err() {
                                log_core1_resume_timeout(" after aborted OTA");
                            }
                            ota_reply_len = abort_ota_with_error(sock80, st, p80, resp_buf, err);
                        }
                    }
                } else {
                    ota_reply_len = abort_ota_with_503(sock80, st, p80, resp_buf);
                }
            }
        } else if matches!(sock80.state(), TcpState::CloseWait) && !sock80.can_recv() {
            p80.ota_session = None;
            p80.ota_active_owner = None;
            st.ota_streaming = false;
            if let Ok(r) = write_http_error(
                resp_buf,
                400,
                "Bad Request",
                "Firmware image validation failed",
                false,
            ) {
                ota_reply_len = Some((r.len(), 400));
            } else {
                abort_p80_socket_reset(sock80, st);
            }
        } else if p80_ota_rx_expired(now_u64, st.req_started_ms, st.ota_rx_started_ms) {
            p80.ota_session = None;
            p80.ota_active_owner = None;
            abort_p80_socket_reset(sock80, st);
        }
    } else {
        p80.ota_active_owner = None;
        st.ota_streaming = false;
        abort_p80_socket_reset(sock80, st);
    }

    if let Some((resp_len, status_code)) = ota_reply_len {
        runtime.on_http_request_served_status(status_code);
        if (200..=299).contains(&status_code) {
            confirm_static_ip_if_pending(runtime, wifi);
        }
        let _ = arm_p80_reply_and_enqueue(sock80, st, resp_buf, Some(resp_len), now_u64);
    }
    did_flash_op
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
#[allow(clippy::too_many_arguments)]
fn try_start_p80_ota_request(
    sock80: &mut smoltcp::socket::tcp::Socket<'_>,
    idx: usize,
    st: &mut Port80WorkerState,
    hdr_buf: &mut [u8],
    resp_buf: &mut [u8],
    p80: &mut P80SharedState,
    runtime: &mut FirmwareRuntime<'static>,
    flash_adapter: &mut EspFlashAdapter<'static>,
    now_u64: u64,
) -> OtaStartOutcome {
    use esp_println::println;
    use klipper_cam_fw::{parse_http_request, OTA_PARTITION_MAX_SIZE};
    use smoltcp::socket::tcp::State as TcpState;

    let mut ota_start_err: Option<(u16, &'static str, &'static str)> = None;
    let mut ota_ready_to_begin: Option<(usize, usize)> = None;
    let mut waiting_hdr_body = false;

    if let Ok(parsed) = parse_http_request(&hdr_buf[..st.req_len]) {
        let needed_body = match parsed.content_length {
            Some(cl) if cl > 0 => cl,
            _ => 0,
        };
        let hdr_bytes = st.req_len.saturating_sub(parsed.body.len());
        if !runtime.server.is_allowed_host(parsed.host) {
            ota_start_err = Some((403, "Forbidden", "Host header not allowed for /update\n"));
        } else if let Err(rej) = runtime
            .server
            .check_ota_auth(parsed.ota_token.unwrap_or(b""))
        {
            ota_start_err = Some((rej.status, rej.reason, rej.body));
        } else if runtime.server.is_reboot_scheduled() {
            ota_start_err = Some((
                409,
                "Conflict",
                "OTA update already committed; reboot pending\n",
            ));
        } else if runtime.server.is_stream_active() {
            ota_start_err = Some((
                409,
                "Conflict",
                "Active MJPEG stream must stop before OTA update\n",
            ));
        } else if needed_body == 0 {
            ota_start_err = Some((400, "Bad Request", "Content-Length header required"));
        } else {
            let max_size = runtime
                .server
                .ota_manager
                .next_update_slot()
                .partition()
                .size
                .min(OTA_PARTITION_MAX_SIZE as u32) as usize;
            if needed_body > max_size {
                ota_start_err = Some((
                    400,
                    "Bad Request",
                    "OTA image size exceeds target partition size",
                ));
            } else if needed_body < klipper_cam_fw::ESP_IMAGE_HEADER_LEN
                || parsed.body.len() > needed_body
            {
                ota_start_err = Some((400, "Bad Request", "Firmware image validation failed"));
            } else if p80.ota_active_owner.is_some() {
                ota_start_err = Some((
                    503,
                    "Service Unavailable",
                    "OTA update in progress on another connection\n",
                ));
            } else if parsed.body.len() < klipper_cam_fw::ESP_IMAGE_HEADER_LEN {
                if ota_headers_exceed_headroom(hdr_bytes, hdr_buf.len()) {
                    ota_start_err = Some((
                        431,
                        "Request Header Fields Too Large",
                        "HTTP headers exceed OTA buffer headroom\n",
                    ));
                } else {
                    if st.ota_rx_started_ms == 0 {
                        st.ota_rx_started_ms = now_u64;
                    }
                    if matches!(sock80.state(), TcpState::CloseWait) && !sock80.can_recv() {
                        ota_start_err =
                            Some((400, "Bad Request", "Firmware image validation failed"));
                    } else {
                        waiting_hdr_body = true;
                    }
                }
            } else if klipper_cam_fw::validate_ota_image_header(
                &parsed.body[..klipper_cam_fw::ESP_IMAGE_HEADER_LEN],
                needed_body,
                max_size,
            )
            .is_err()
            {
                ota_start_err = Some((400, "Bad Request", "Firmware image validation failed"));
            } else {
                ota_ready_to_begin = Some((hdr_bytes, needed_body));
            }
        }
    }

    if waiting_hdr_body {
        return OtaStartOutcome::WaitingHeaderBody;
    }
    if let Some((status, reason, body)) = ota_start_err {
        return if reply_p80_http_error_or_abort(sock80, st, resp_buf, status, reason, body, now_u64)
        {
            OtaStartOutcome::AbortedEarly
        } else {
            OtaStartOutcome::RepliedError
        };
    }

    let Some((hdr_bytes, content_len)) = ota_ready_to_begin else {
        return OtaStartOutcome::NotOta;
    };
    if let Ok(guard) = klipper_cam_fw::Core1PauseGuard::new(&XtensaCore1Park) {
        let booted_slot = runtime.server.ota_manager.running_slot();
        let prep_res = if runtime.server.ota_manager.pending_reboot_slot().is_none() {
            match klipper_cam_fw::OtaDataManager::load_from_flash(flash_adapter) {
                Ok(mut loaded) => {
                    if loaded.active_slot() == booted_slot {
                        loaded.set_running_slot_from_mmu(booted_slot);
                        runtime.server.ota_manager = loaded;
                    }
                    runtime
                        .server
                        .ota_manager
                        .begin_ota_session_cooperative(flash_adapter, content_len)
                }
                Err(err) => {
                    OTA_FLASH_ERRORS.fetch_add(1, Ordering::Relaxed);
                    println!(
                        concat!(
                            "[KLIPPER-CAM-RS] [OTA] otadata load ",
                            "failed ({:?}); refusing OTA"
                        ),
                        err
                    );
                    Err(err)
                }
            }
        } else {
            Err(klipper_cam_fw::OtaError::RollbackStateInvalid)
        };
        match (prep_res, guard.resume()) {
            (Ok(sess), Ok(())) => {
                let init_body_len = st.req_len.saturating_sub(hdr_bytes);
                hdr_buf.copy_within(hdr_bytes..st.req_len, 0);
                st.req_len = 0;
                st.ota_streaming = true;
                st.ota_expected_len = content_len;
                st.ota_total_received = init_body_len;
                st.ota_stage_off = 0;
                st.ota_stage_len = init_body_len;
                st.req_started_ms = now_u64;
                st.ota_rx_started_ms = now_u64;
                p80.ota_active_owner = Some(idx);
                p80.ota_session = Some(sess);
                OtaStartOutcome::StartedFlashOp
            }
            (Err(err), _) | (Ok(_), Err(err)) => {
                if reply_p80_ota_error_or_abort(sock80, st, resp_buf, err, now_u64) {
                    OtaStartOutcome::AbortedEarly
                } else {
                    OtaStartOutcome::RepliedError
                }
            }
        }
    } else if reply_p80_http_error_or_abort(
        sock80,
        st,
        resp_buf,
        503,
        "Service Unavailable",
        "503 Camera core busy; retry OTA\n",
        now_u64,
    ) {
        OtaStartOutcome::AbortedEarly
    } else {
        OtaStartOutcome::RepliedError
    }
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
#[allow(clippy::too_many_arguments)]
fn handle_p80_flash_request(
    parsed_req: Option<&klipper_cam_fw::HttpRequest<'_>>,
    raw_req: &[u8],
    ka_conn: &mut KeepAliveConnState,
    ka_ctx: HttpKeepAliveContext,
    resp_buf: &mut [u8],
    p80: &mut P80SharedState,
    runtime: &mut FirmwareRuntime<'static>,
    flash_adapter: &mut EspFlashAdapter<'static>,
    now_u64: u64,
) -> Result<(usize, u16, bool), klipper_cam_fw::HttpError> {
    if let Ok(outer_guard) = klipper_cam_fw::Core1PauseGuard::new(&XtensaCore1Park) {
        let res = match parsed_req {
            Some(parsed) => runtime
                .server
                .handle_request_with_keep_alive(
                    ServerPort::Control,
                    parsed,
                    ka_conn,
                    ka_ctx,
                    resp_buf,
                    flash_adapter,
                )
                .map(|r| (r.bytes.len(), r.status_code, r.keep_alive())),
            None => runtime
                .server
                .handle_raw_request_with_keep_alive(
                    ServerPort::Control,
                    raw_req,
                    ka_conn,
                    ka_ctx,
                    resp_buf,
                    flash_adapter,
                )
                .map(|r| (r.bytes.len(), r.status_code, r.keep_alive())),
        };
        if runtime.server.is_reboot_scheduled() {
            // M-019: Keep Core 1 parked across TX flush and reset.
            core::mem::forget(outer_guard);
            if p80.reboot_scheduled_at_ms.is_none() {
                p80.reboot_scheduled_at_ms = Some(now_u64);
            }
        } else if outer_guard.resume().is_err() {
            log_core1_resume_timeout(" after flash request");
        }
        res
    } else {
        log_core1_pause_timeout("refusing flash write request");
        ka_conn.mark_closing();
        write_http_error(
            resp_buf,
            503,
            "Service Unavailable",
            "503 Camera core busy; retry request\n",
            false,
        )
        .map(|s| (s.len(), 503, false))
    }
}

#[cfg(target_arch = "xtensa")]
#[cfg_attr(target_arch = "xtensa", link_section = ".hot.text")]
fn populate_status_diagnostics(
    runtime: &mut FirmwareRuntime<'static>,
    net_device: &mut FwWifiDriver,
    p80: &mut P80SharedState,
    now_u64: u64,
) {
    sync_wifi_fw_stats(net_device);
    let status_wifi_rssi = if net_device.is_connected() {
        Some(i32::from(net_device.rssi()))
    } else {
        None
    };
    let free_dram = esp_alloc::HEAP.free_caps(esp_alloc::MemoryCapability::Internal.into()) as u32;
    let core1_stack_hwm = if !p80.core1_stack_base.is_null() && p80.core1_stack_len > 0 {
        // JUSTIFICATION: Volatile byte-level scan of Core 1's downward-growing
        // stack canary without forming `&[u8]` references that would alias
        // `&mut Stack<8192>`.
        // SAFETY:
        // 1. Preconditions: base and len came from APP_CORE_STACK.
        // 2. Alignment: `u8` has alignment 1.
        // 3. Provenance & Lifetime: `'static` `.bss` stack memory.
        // 4. Aliasing: Raw volatile byte reads form zero refs.
        // 5. Volatile Semantics: `read_volatile` reads SRAM.
        // 6. Panic Safety: Bounded scan cannot panic or unwind.
        unsafe {
            p80.core1_hwm_cache
                .sample(p80.core1_stack_base, p80.core1_stack_len, now_u64)
        }
    } else {
        0
    };
    runtime.server.set_extended_telemetry(
        now_u64 as i64,
        free_dram,
        p80.free_psram_bytes,
        status_wifi_rssi,
    );
    runtime.server.set_diagnostics(
        reset_reason_label(BOOT_RESET_REASON.load(Ordering::Relaxed)),
        boot_app_sha256_str(),
        free_dram,
        core1_stack_hwm,
        FW_STATS.snapshot(),
    );
}

#[cfg(target_arch = "xtensa")]
#[cfg_attr(target_arch = "xtensa", link_section = ".hot.text")]
#[allow(clippy::too_many_arguments)]
fn step_p80_socket_hot<F: FrameSource>(
    sock80: &mut smoltcp::socket::tcp::Socket<'_>,
    idx: usize,
    st: &mut Port80WorkerState,
    hdr_buf: &mut [u8],
    resp_buf: &mut [u8],
    snap_pin: &mut Option<F::Pin>,
    p80: &mut P80SharedState,
    frame_src: &mut F,
    runtime: &mut FirmwareRuntime<'static>,
    net_device: &mut FwWifiDriver,
    wifi: &mut WifiSupervisorState,
    flash_adapter: &mut EspFlashAdapter<'static>,
    ka_ctx: HttpKeepAliveContext,
    now_u64: u64,
) -> (bool, bool) {
    use klipper_cam_fw::HttpMethod;
    use smoltcp::socket::tcp::State as TcpState;

    let mut did_flash_op = false;
    let mut did_tx_enqueue = false;

    if !sock80.is_open() {
        let clean = matches!(sock80.state(), TcpState::TimeWait);
        teardown_p80_socket(
            sock80, idx, st, p80, snap_pin, frame_src, now_u64, clean, true,
        );
        return (false, false);
    }

    if sock80.is_active() {
        if st.conn_active_ms == 0 {
            st.conn_active_ms = now_u64;
            st.keep_alive.on_accept(now_u64);
        }
    } else {
        st.conn_active_ms = 0;
        if !st.closing
            && st.tx_len == 0
            && st.req_len == 0
            && st.fresh_snap_wait.is_none()
            && !st.ota_streaming
        {
            return (false, false);
        }
    }

    if st.closing {
        let close_state = sock80.state();
        let finished_cleanly = matches!(close_state, TcpState::TimeWait | TcpState::Closed);
        let active_fin = matches!(
            close_state,
            TcpState::FinWait1 | TcpState::Closing | TcpState::LastAck
        );
        match evaluate_p80_closing(
            sock80.is_active(),
            finished_cleanly,
            active_fin,
            now_u64,
            st.close_deadline_ms,
        ) {
            Ok(Port80CloseStep::RecycleClean) => {
                teardown_p80_socket(
                    sock80, idx, st, p80, snap_pin, frame_src, now_u64, true, false,
                );
            }
            Ok(Port80CloseStep::AbortAndReset) => {
                teardown_p80_socket(
                    sock80, idx, st, p80, snap_pin, frame_src, now_u64, false, false,
                );
            }
            Ok(Port80CloseStep::DrainActiveFin) => {
                did_tx_enqueue = true;
            }
            Ok(Port80CloseStep::Wait) | Err(_) => {}
        }
        return (false, did_tx_enqueue);
    }

    if st.tx_len > 0 {
        let cur_q = sock80.send_queue();
        if cur_q < st.last_send_queue {
            st.last_send_queue = cur_q;
            st.close_deadline_ms = now_u64.saturating_add(P80_TX_IDLE_TIMEOUT_MS);
        }
        let peer_disconnected = !sock80.is_active()
            || !sock80.may_send()
            || matches!(
                sock80.state(),
                TcpState::Closing | TcpState::LastAck | TcpState::TimeWait | TcpState::Closed
            )
            || p80_tx_deadline_exceeded(now_u64, st.tx_started_ms, st.close_deadline_ms);
        if peer_disconnected {
            let clean = matches!(sock80.state(), TcpState::TimeWait | TcpState::Closed);
            teardown_p80_socket(
                sock80, idx, st, p80, snap_pin, frame_src, now_u64, clean, false,
            );
            return (false, did_tx_enqueue);
        } else if st.tx_off < st.tx_len {
            if sock80.can_send() {
                let prev_off = st.tx_off;
                if st.is_snapshot {
                    let sporadic = (p80.snap_sporadic_mask & (1u8 << idx)) != 0;
                    if !p80_socket_is_yielding_sporadic(
                        st,
                        p80.snap_sporadic_mask,
                        idx,
                        p80.p81_tx_busy,
                        now_u64,
                    ) {
                        if let Some(plan) = select_fair_p80_p81_burst(
                            p80.last_burst_turn,
                            true,
                            p80.p81_tx_busy,
                            sporadic,
                        ) {
                            if plan.turn == BurstTurn::Port80 {
                                if let (Some(tok), Some(hdr)) =
                                    (snap_pin.as_ref(), resp_buf.get(..st.snap_hdr_len))
                                {
                                    let payload = frame_src.slot_bytes(tok);
                                    enqueue_hdr_and_payload_zero_copy(
                                        sock80,
                                        hdr,
                                        payload,
                                        &mut st.tx_off,
                                        plan.max_inflight_bytes,
                                        plan.chunk_bytes,
                                    );
                                    p80.last_burst_turn = BurstTurn::Port80;
                                }
                            }
                        }
                    }
                    if st.tx_off >= st.tx_len {
                        p80.last_snapshot_start_ms = now_u64;
                        if let Some(tok) = snap_pin.take() {
                            frame_src.unpin_slot(tok);
                        }
                    }
                } else {
                    enqueue_tcp_sliding_window(sock80, resp_buf, &mut st.tx_off, st.tx_len);
                }
                if st.tx_off != prev_off {
                    st.close_deadline_ms = now_u64.saturating_add(P80_TX_IDLE_TIMEOUT_MS);
                    st.last_send_queue = sock80.send_queue();
                    did_tx_enqueue = true;
                }
            }
            return (false, did_tx_enqueue);
        } else if sock80.send_queue() == 0 {
            if st.is_snapshot {
                p80.last_snapshot_start_ms = now_u64;
                if let Some(tok) = snap_pin.take() {
                    frame_src.unpin_slot(tok);
                }
                st.is_snapshot = false;
                p80.snap_sporadic_mask &= !(1u8 << idx);
                st.snap_hdr_len = 0;
                p80.post_snapshot_refresh_at_ms = Some(now_u64.saturating_add(2));
            }
            match st.keep_alive.on_response_flushed(now_u64) {
                Ok(PostTxAction::KeepOpen) => {
                    let leftover = st.req_len;
                    st.reset_for_keep_alive(leftover, now_u64);
                }
                Ok(PostTxAction::CloseSocket) | Err(_) => {
                    tcp_socket_close(sock80);
                    st.enter_closing(now_u64);
                    st.keep_alive.mark_closing();
                    return (false, did_tx_enqueue);
                }
            }
        } else {
            return (false, did_tx_enqueue);
        }
    }

    if let Some(wait) = st.fresh_snap_wait {
        if !sock80.is_active() || !sock80.may_send() {
            teardown_p80_socket(
                sock80, idx, st, p80, snap_pin, frame_src, now_u64, false, false,
            );
        } else if poll_fresh_snapshot_wait(frame_src, wait, now_u64).unwrap_or(true) {
            st.fresh_snap_wait = None;
            let planned = st
                .fresh_snap_conn
                .take()
                .unwrap_or(ResponseConnection::Close);
            start_p80_zero_copy_snapshot_deferred(
                runtime, frame_src, sock80, idx, st, p80, resp_buf, snap_pin, planned, ka_ctx,
                now_u64,
            );
            if st.tx_off > 0 {
                did_tx_enqueue = true;
            }
            if st.is_snapshot {
                confirm_static_ip_if_pending(runtime, wifi);
            }
        }
        return (false, did_tx_enqueue);
    }

    if st.ota_streaming {
        did_flash_op = step_p80_ota_streaming(
            sock80,
            st,
            hdr_buf,
            resp_buf,
            p80,
            runtime,
            wifi,
            flash_adapter,
            now_u64,
        );
        return (did_flash_op, false);
    }

    let mut aborted_early = false;
    if sock80.can_recv() || st.req_len > 0 {
        if sock80.can_recv() {
            if st.req_started_ms == 0 {
                st.req_started_ms = now_u64;
            }
            let avail = hdr_buf.len().saturating_sub(st.req_len);
            if avail > 0 {
                if let Ok(n) = sock80.recv_slice(&mut hdr_buf[st.req_len..st.req_len + avail]) {
                    st.req_len += n;
                }
            }
        }

        let peer_closed_rx = matches!(sock80.state(), TcpState::CloseWait);
        let is_ota_or_oversize = match parse_framed_http_request(&hdr_buf[..st.req_len]) {
            Ok(
                FramedRequestState::Complete { ref request, .. }
                | FramedRequestState::IncompleteBody { ref request, .. },
            ) if request.method == HttpMethod::Post && request.path == "/update" => Some(true),
            Ok(FramedRequestState::IncompleteBody {
                needed_total_len, ..
            }) if needed_total_len > hdr_buf.len() => Some(false),
            _ => None,
        };

        let mut handled_ota = false;
        if let Some(is_update_post) = is_ota_or_oversize {
            st.keep_alive.mark_closing();
            if is_update_post {
                match try_start_p80_ota_request(
                    sock80,
                    idx,
                    st,
                    hdr_buf,
                    resp_buf,
                    p80,
                    runtime,
                    flash_adapter,
                    now_u64,
                ) {
                    OtaStartOutcome::StartedFlashOp => {
                        did_flash_op = true;
                        handled_ota = true;
                    }
                    OtaStartOutcome::AbortedEarly => {
                        aborted_early = true;
                        handled_ota = true;
                    }
                    OtaStartOutcome::WaitingHeaderBody | OtaStartOutcome::RepliedError => {
                        handled_ota = true;
                    }
                    OtaStartOutcome::NotOta => {}
                }
            } else {
                aborted_early = reply_p80_http_error_or_abort(
                    sock80,
                    st,
                    resp_buf,
                    413,
                    "Content Too Large",
                    "Payload exceeds maximum buffer capacity\n",
                    now_u64,
                );
                handled_ota = true;
            }
        }

        if !handled_ota {
            let framed_state = parse_framed_http_request(&hdr_buf[..st.req_len]);
            let mut compact_consumed: Option<usize> = None;
            let mut clear_rx_all = false;
            match framed_state {
                Ok(FramedRequestState::Complete {
                    request,
                    consumed_len,
                    ..
                }) => {
                    let is_snapshot_req = request.method == HttpMethod::Get
                        && (request.path == "/snapshot"
                            || (request.path == "/"
                                && request.query.is_some_and(|q| {
                                    klipper_cam_fw::http::query_has_pair(q, "action=snapshot")
                                })));
                    let is_status_req =
                        request.method == HttpMethod::Get && request.path == "/status";
                    if is_status_req {
                        populate_status_diagnostics(runtime, net_device, p80, now_u64);
                        p80.last_snapshot_start_ms = now_u64;
                    }
                    if is_snapshot_req {
                        let sync = if runtime.server.control_state.dirty {
                            ControlSyncState::Dirty
                        } else {
                            ControlSyncState::Clean
                        };
                        let armed = if runtime.server.control_state.role.requires_fresh_snapshot() {
                            FreshSnapshotWait::arm(frame_src.frame_seq(), sync, now_u64).ok()
                        } else {
                            None
                        };
                        if let Some(wait) = armed {
                            let planned = st
                                .keep_alive
                                .plan_response(
                                    &request,
                                    ServerPort::Control,
                                    runtime.server.is_reboot_scheduled(),
                                    ka_ctx,
                                )
                                .unwrap_or(ResponseConnection::Close);
                            st.fresh_snap_wait = Some(wait);
                            st.fresh_snap_conn = Some(planned);
                            compact_consumed = Some(consumed_len);
                        } else {
                            start_p80_zero_copy_snapshot_req(
                                runtime, frame_src, sock80, idx, st, p80, resp_buf, snap_pin,
                                &request, ka_ctx, now_u64,
                            );
                            if st.is_snapshot {
                                confirm_static_ip_if_pending(runtime, wifi);
                            }
                            if st.tx_off > 0 {
                                did_tx_enqueue = true;
                            }
                            if !st.closing {
                                compact_consumed = Some(consumed_len);
                            }
                        }
                    } else {
                        let flash_needs_pause =
                            runtime.server.request_needs_core1_flash_pause(&request);
                        let handle_res = if flash_needs_pause {
                            handle_p80_flash_request(
                                Some(&request),
                                &hdr_buf[..consumed_len],
                                &mut st.keep_alive,
                                ka_ctx,
                                resp_buf,
                                p80,
                                runtime,
                                flash_adapter,
                                now_u64,
                            )
                        } else {
                            runtime
                                .server
                                .handle_request_with_keep_alive(
                                    ServerPort::Control,
                                    &request,
                                    &mut st.keep_alive,
                                    ka_ctx,
                                    resp_buf,
                                    flash_adapter,
                                )
                                .map(|r| (r.bytes.len(), r.status_code, r.keep_alive()))
                        };
                        match handle_res {
                            Ok((resp_len, status_code, keep_alive)) => {
                                runtime.on_http_request_served_status(status_code);
                                if (200..=299).contains(&status_code) {
                                    confirm_static_ip_if_pending(runtime, wifi);
                                }
                                st.arm_tx_keep_alive(resp_len, now_u64);
                                enqueue_tcp_sliding_window(
                                    sock80,
                                    resp_buf,
                                    &mut st.tx_off,
                                    st.tx_len,
                                );
                                st.last_send_queue = sock80.send_queue();
                                did_tx_enqueue = true;
                                if keep_alive {
                                    compact_consumed = Some(consumed_len);
                                } else {
                                    clear_rx_all = true;
                                    close_p80_after_enqueue(
                                        sock80,
                                        st,
                                        KeepAliveContext {
                                            client_wants_keep_alive: false,
                                            status_code,
                                            is_ota: false,
                                            reboot_scheduled: runtime.server.is_reboot_scheduled(),
                                            pending_control_update: runtime
                                                .server
                                                .has_pending_control_update(),
                                            active_p80_sockets: usize::from(
                                                ka_ctx.active_p80_sockets,
                                            ),
                                            requests_served: st.keep_alive.requests_served(),
                                        },
                                    );
                                }
                            }
                            Err(_) => {
                                clear_rx_all = true;
                                tcp_socket_close(sock80);
                                st.enter_closing(now_u64);
                                st.keep_alive.mark_closing();
                            }
                        }
                    }
                }
                Ok(FramedRequestState::IncompleteBody { .. }) if peer_closed_rx => {
                    match runtime.server.handle_raw_request_with_keep_alive(
                        ServerPort::Control,
                        &hdr_buf[..st.req_len],
                        &mut st.keep_alive,
                        ka_ctx,
                        resp_buf,
                        flash_adapter,
                    ) {
                        Ok(reply) => {
                            let resp_len = reply.bytes.len();
                            let status_code = reply.status_code;
                            runtime.on_http_request_served_status(status_code);
                            clear_rx_all = true;
                            st.arm_tx(resp_len, now_u64);
                            enqueue_tcp_sliding_window(sock80, resp_buf, &mut st.tx_off, st.tx_len);
                            st.last_send_queue = sock80.send_queue();
                            did_tx_enqueue = true;
                            close_p80_after_enqueue(
                                sock80,
                                st,
                                KeepAliveContext {
                                    client_wants_keep_alive: false,
                                    status_code,
                                    is_ota: false,
                                    reboot_scheduled: runtime.server.is_reboot_scheduled(),
                                    pending_control_update: runtime
                                        .server
                                        .has_pending_control_update(),
                                    active_p80_sockets: usize::from(ka_ctx.active_p80_sockets),
                                    requests_served: st.keep_alive.requests_served(),
                                },
                            );
                        }
                        Err(_) => {
                            clear_rx_all = true;
                            tcp_socket_close(sock80);
                            st.enter_closing(now_u64);
                            st.keep_alive.mark_closing();
                        }
                    }
                }
                Ok(FramedRequestState::IncompleteHeaders)
                    if st.req_len >= hdr_buf.len() || (peer_closed_rx && st.req_len > 0) =>
                {
                    match runtime.server.handle_raw_request_with_keep_alive(
                        ServerPort::Control,
                        &hdr_buf[..st.req_len],
                        &mut st.keep_alive,
                        ka_ctx,
                        resp_buf,
                        flash_adapter,
                    ) {
                        Ok(reply) => {
                            let resp_len = reply.bytes.len();
                            let status_code = reply.status_code;
                            runtime.on_http_request_served_status(status_code);
                            clear_rx_all = true;
                            st.arm_tx(resp_len, now_u64);
                            enqueue_tcp_sliding_window(sock80, resp_buf, &mut st.tx_off, st.tx_len);
                            st.last_send_queue = sock80.send_queue();
                            did_tx_enqueue = true;
                            close_p80_after_enqueue(
                                sock80,
                                st,
                                KeepAliveContext {
                                    client_wants_keep_alive: false,
                                    status_code,
                                    is_ota: false,
                                    reboot_scheduled: runtime.server.is_reboot_scheduled(),
                                    pending_control_update: runtime
                                        .server
                                        .has_pending_control_update(),
                                    active_p80_sockets: usize::from(ka_ctx.active_p80_sockets),
                                    requests_served: st.keep_alive.requests_served(),
                                },
                            );
                        }
                        Err(_) => {
                            clear_rx_all = true;
                            tcp_socket_close(sock80);
                            st.enter_closing(now_u64);
                            st.keep_alive.mark_closing();
                        }
                    }
                }
                Err(_) if st.req_len > 0 => {
                    match runtime.server.handle_raw_request_with_keep_alive(
                        ServerPort::Control,
                        &hdr_buf[..st.req_len],
                        &mut st.keep_alive,
                        ka_ctx,
                        resp_buf,
                        flash_adapter,
                    ) {
                        Ok(reply) => {
                            let resp_len = reply.bytes.len();
                            let status_code = reply.status_code;
                            runtime.on_http_request_served_status(status_code);
                            clear_rx_all = true;
                            st.arm_tx(resp_len, now_u64);
                            enqueue_tcp_sliding_window(sock80, resp_buf, &mut st.tx_off, st.tx_len);
                            st.last_send_queue = sock80.send_queue();
                            did_tx_enqueue = true;
                            close_p80_after_enqueue(
                                sock80,
                                st,
                                KeepAliveContext {
                                    client_wants_keep_alive: false,
                                    status_code,
                                    is_ota: false,
                                    reboot_scheduled: runtime.server.is_reboot_scheduled(),
                                    pending_control_update: runtime
                                        .server
                                        .has_pending_control_update(),
                                    active_p80_sockets: usize::from(ka_ctx.active_p80_sockets),
                                    requests_served: st.keep_alive.requests_served(),
                                },
                            );
                        }
                        Err(_) => {
                            clear_rx_all = true;
                            tcp_socket_close(sock80);
                            st.enter_closing(now_u64);
                            st.keep_alive.mark_closing();
                        }
                    }
                }
                Ok(
                    FramedRequestState::IncompleteBody { .. }
                    | FramedRequestState::IncompleteHeaders,
                )
                | Err(_) => {}
            }
            if clear_rx_all {
                st.req_len = 0;
            } else if let Some(consumed) = compact_consumed {
                if compact_request_buffer(hdr_buf, &mut st.req_len, consumed).is_err() {
                    st.req_len = 0;
                }
            }
        }
    }

    if !aborted_early
        && st.tx_len == 0
        && !st.closing
        && !st.ota_streaming
        && st.fresh_snap_wait.is_none()
    {
        let reap_state = P80IdleReapState {
            aborted_early,
            ota_streaming: st.ota_streaming,
            tx_len: st.tx_len,
            closing: st.closing,
            fresh_snap_wait: st.fresh_snap_wait,
        };
        let close_wait_empty = matches!(sock80.state(), TcpState::CloseWait) && !sock80.can_recv();
        match evaluate_p80_keep_alive_idle(reap_state, st, ka_ctx, close_wait_empty) {
            Ok(Port80IdleDisposition::GracefulClose) => {
                if let Some(tok) = snap_pin.take() {
                    frame_src.unpin_slot(tok);
                }
                tcp_socket_close(sock80);
                st.enter_closing(now_u64);
                st.keep_alive.mark_closing();
            }
            Ok(Port80IdleDisposition::AbortAndReset) => {
                teardown_p80_socket(
                    sock80, idx, st, p80, snap_pin, frame_src, now_u64, false, false,
                );
            }
            Ok(Port80IdleDisposition::Wait) | Err(_) => {}
        }
    }
    (did_flash_op, did_tx_enqueue)
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn handle_wifi_reconnected(
    net_device: &mut FwWifiDriver,
    runtime: &mut FirmwareRuntime<'static>,
    wifi: &mut WifiSupervisorState,
    p81: &mut Port81StreamProgress,
    now_u64: u64,
) {
    wifi.was_connected = true;
    wifi.connect_ms = now_u64;
    wifi.current_bssid = net_device.bssid();
    wifi.weak_link_timer.reset();
    wifi.roam_rssi_ewma_x16 = None;
    wifi.roam_backoff.on_associated();
    wifi.roam_scan.cancel();
    wifi.addba_budget.reset();
    wifi.last_logged_addba_st = None;
    wifi.last_logged_ba_active = false;
    p81.last_tx_progress_ms = wifi.connect_ms;
    // Keep CoexState::Connect pinned for Wi-Fi-only throughput; assumes BT
    // coexistence remains inactive (`LOGIC-062`).
    net_device.set_coex_state(esp32_cam_wifi_mac::CoexState::Connect);
    print_kcam_args(format_args!(
        "[WIFI] Reconnected to AP (channel {}, aid {})",
        net_device.channel(),
        net_device.aid()
    ));
    let announce_ip = wifi.current_ip_octets.zip(wifi.current_gw_octets);
    after_sta_associated(
        runtime,
        &mut wifi.static_ip_arp_pending,
        net_device,
        wifi.mac,
        announce_ip,
        wifi.is_static_mode,
    );
    if announce_ip.is_some() {
        wifi.last_arp_announce_ms = wifi.connect_ms;
    }
    wifi.last_mac_hw_ms = 0;
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
#[allow(clippy::too_many_arguments)]
fn step_wifi_ampdu_and_roam(
    net_device: &mut FwWifiDriver,
    runtime: &mut FirmwareRuntime<'static>,
    wifi: &mut WifiSupervisorState,
    p81: &mut Port81StreamProgress,
    ota_active: bool,
    now_u64: u64,
) {
    use klipper_cam_fw::{
        roam_scan_trigger, RoamDecision, RoamGate, TxRateSample, ROAM_CHECK_INTERVAL_MS,
        ROAM_TRIGGER_RSSI_DBM,
    };

    if net_device.ampdu_tx_enabled() {
        let ampdu_diag = net_device.ampdu_diag();
        let (ba_active, addba_st, a_ok, a_fail, a_sub, ba_rx, ba_acked) = ampdu_diag;
        let state_changed = ba_active != wifi.last_logged_ba_active
            || addba_st != wifi.last_logged_addba_st
            || a_fail != wifi.last_logged_a_fail;
        let rate_ok = is_periodic_log_due(
            !wifi.has_logged_ampdu,
            now_u64,
            wifi.last_ampdu_log_ms,
            PERIODIC_LOG_INTERVAL_MS,
        )
        .unwrap_or(false);
        if state_changed && rate_ok {
            wifi.last_logged_ba_active = ba_active;
            wifi.last_logged_addba_st = addba_st;
            wifi.last_logged_a_fail = a_fail;
            wifi.has_logged_ampdu = true;
            wifi.last_ampdu_log_ms = now_u64;
            let (a_part, a_miss) = net_device.ampdu_ext_diag();
            let a_probe = net_device.ampdu_probe_diag();
            let hw_ba = net_device.read_tx_blockack();
            print_kcam_args(format_args!(
                "[AMPDU] ba={} st={:?} ok={} fail={} sub={} ba_rx={} ba_ack={} part={} miss={} hw_ba={:x?} ht={:#x}/{:#x} ack_m={:#x} last={} ok4={}/{} nb4={}/{}",
                ba_active,
                addba_st,
                a_ok,
                a_fail,
                a_sub,
                ba_rx,
                ba_acked,
                a_part,
                a_miss,
                hw_ba,
                a_probe.ap_ht_cap,
                a_probe.ap_ht_ampdu,
                a_probe.ack_fail_mask,
                a_probe.ack_fail_last,
                a_probe.ok_le4,
                a_probe.ok_gt4,
                a_probe.noba_le4,
                a_probe.noba_gt4
            ));
        }
        wifi.addba_budget.observe_status(addba_st);
        wifi.addba_budget.observe_session(now_u64, ba_active);
        if wifi
            .addba_budget
            .may_negotiate(now_u64, ba_active, wifi.roam_scan.active)
        {
            let sent = net_device.initiate_tx_ba(0, now_u64);
            wifi.addba_budget.record_try(now_u64, sent.is_ok());
            if let Err(err) = sent {
                if now_u64.saturating_sub(wifi.last_addba_err_log_ms) >= PERIODIC_LOG_INTERVAL_MS {
                    wifi.last_addba_err_log_ms = now_u64;
                    print_kcam_args(format_args!("[AMPDU] initiate_tx_ba err={err:?}"));
                }
            }
        }
    }

    if is_pwctrl_due(
        now_u64,
        wifi.last_pwctrl_ms,
        net_device.is_tx_in_flight(),
        PWCTRL_MIN_INTERVAL_MS,
        PWCTRL_MAX_INTERVAL_MS,
    )
    .unwrap_or(false)
    {
        wifi.last_pwctrl_ms = now_u64;
        phy_run_tx_pwctrl_bg();
    }

    if wifi.roam_scan.active && ota_active {
        write_kcam_line("[ROAM] OTA upload started; roam scan cancelled");
        wifi.roam_scan.cancel();
        wifi.weak_link_timer.reset();
        wifi.addba_budget.on_scan_end();
    }

    if wifi.roam_scan.active
        && now_u64.saturating_sub(wifi.roam_scan.last_ch_done_ms) >= ROAM_HOME_GAP_MS
    {
        let ch = wifi.roam_scan.next_ch;
        let isr_rx_q = net_device
            .is_isr_rx_owned()
            .then_some(wifi_mac_isr_opt_in::raw_rx_queue());
        let step_res = net_device.scan_roam_single_channel_with_isr_rx(
            ch,
            wifi.ssid.as_bytes(),
            ROAM_SINGLE_CH_DWELL_MS,
            (now_millis, feed_rtc_wdt),
            (&mut wifi.roam_scan.out, &mut wifi.roam_scan.count),
            isr_rx_q,
        );
        p81.last_tx_progress_ms = now_millis();
        match step_res {
            Ok(true) => {
                wifi.roam_scan.next_ch = ch.saturating_add(1);
                wifi.roam_scan.last_ch_done_ms = now_millis();
            }
            Ok(false) => {
                wifi.roam_scan.next_ch = ROAM_MAX_CHANNEL.saturating_add(1);
            }
            Err(e) => {
                print_kcam_args(format_args!("[ROAM] Channel {} scan failed: {:?}", ch, e));
                wifi.roam_scan.cancel();
                wifi.roam_backoff.on_no_better_ap();
                wifi.weak_link_timer.reset();
                wifi.addba_budget.on_scan_end();
            }
        }
        if wifi.roam_scan.active && wifi.roam_scan.next_ch > ROAM_MAX_CHANNEL {
            let r_cur = net_device.rssi();
            let decision = wifi.roam_scan.finish_decision(net_device.channel(), r_cur);
            wifi.addba_budget.on_scan_end();
            if let RoamDecision::Roam(target) = decision {
                let tb = target.bssid();
                print_kcam_args(format_args!(
                    concat!(
                        "[ROAM] Roaming {}dBm -> ",
                        "bssid={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} ",
                        "ch={} avg={}dBm"
                    ),
                    r_cur,
                    tb[0],
                    tb[1],
                    tb[2],
                    tb[3],
                    tb[4],
                    tb[5],
                    target.channel(),
                    target.rssi_avg()
                ));
                let roam_res = roam_to_candidate(net_device, wifi.ssid, wifi.pass, &target, || {});
                wifi.roam_backoff
                    .on_roam_result(wifi.roam_scan.trigger, roam_res.is_some());
                match roam_res {
                    Some(info) => {
                        wifi.addba_budget.reset();
                        FW_STATS.record_roam_handoff();
                        print_kcam_args(format_args!(
                            "[ROAM] Roamed to AP (channel {}, aid {})",
                            info.channel, info.aid
                        ));
                        wifi.current_bssid = Some(info.bssid);
                        wifi.roam_rssi_ewma_x16 = None;
                        wifi.connect_ms = now_millis();
                        wifi.last_wifi_connected_ms = wifi.connect_ms;
                        p81.last_tx_progress_ms = wifi.connect_ms;
                        let announce_ip = wifi.current_ip_octets.zip(wifi.current_gw_octets);
                        after_sta_associated(
                            runtime,
                            &mut wifi.static_ip_arp_pending,
                            net_device,
                            wifi.mac,
                            announce_ip,
                            wifi.is_static_mode,
                        );
                        if announce_ip.is_some() {
                            wifi.last_arp_announce_ms = wifi.connect_ms;
                        }
                    }
                    None => {
                        write_kcam_line(concat!(
                            "[ROAM] Roam failed; ",
                            "base config restored, reconnect path will recover"
                        ));
                        wifi.current_bssid = None;
                        wifi.was_connected = false;
                    }
                }
            } else {
                wifi.roam_backoff.on_no_better_ap();
                print_kcam_args(format_args!(
                    "[ROAM] No better AP; staying (next scan in {} s)",
                    wifi.roam_backoff.interval_ms() / 1000
                ));
            }
            wifi.weak_link_timer.reset();
        }
    }

    if !wifi.roam_scan.active
        && now_u64.saturating_sub(wifi.last_roam_check_ms) >= ROAM_CHECK_INTERVAL_MS
    {
        wifi.last_roam_check_ms = now_u64;
        let r = net_device.rssi();
        let (next_x16, r_smooth) = smooth_rssi_ewma_x16(wifi.roam_rssi_ewma_x16, r);
        wifi.roam_rssi_ewma_x16 = Some(next_x16);
        let tx_rate_x2 = net_device.sta_tx_rate_mbps_x2();
        let health = wifi.weak_link_timer.update_link_health(
            now_u64,
            r_smooth,
            ROAM_TRIGGER_RSSI_DBM,
            klipper_cam_fw::ROAM_RECOVERY_HYSTERESIS_DB,
            TxRateSample {
                mbps_x2: tx_rate_x2,
                max_mbps_x2: net_device.sta_tx_max_rate_mbps_x2(),
                frames_total: net_device.sta_tx_frames_total(),
            },
        );
        wifi.roam_backoff.on_link_health(&health);
        let gate = RoamGate {
            interval_elapsed: wifi
                .last_roam_scan_ms
                .is_none_or(|t| now_u64.saturating_sub(t) >= wifi.roam_backoff.interval_ms()),
            stream_active: p81.owner.is_some(),
            ota_active,
            rssi: r_smooth,
        };
        if let Some(bssid) = wifi.current_bssid {
            if let Some(trigger) = roam_scan_trigger(&health, &gate) {
                print_kcam_args(format_args!(
                    concat!(
                        "[ROAM] Link weak for {} ms ",
                        "(rssi={}dBm trig={}dBm, tx_x2={}, {:?}, hyst={}dB); ",
                        "starting incremental roam scan"
                    ),
                    health.weak_ms,
                    r,
                    ROAM_TRIGGER_RSSI_DBM,
                    tx_rate_x2,
                    trigger,
                    trigger.hysteresis_db()
                ));
                wifi.last_roam_scan_ms = Some(now_u64);
                FW_STATS.record_roam_scan();
                wifi.roam_scan.start(now_u64, bssid, trigger);
            }
        }
    }
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn handle_wifi_disconnected(
    net_device: &mut FwWifiDriver,
    runtime: &mut FirmwareRuntime<'static>,
    wifi: &mut WifiSupervisorState,
    ota_active: bool,
    now_u64: u64,
) {
    wifi.roam_scan.cancel();
    wifi.weak_link_timer.reset();
    wifi.roam_rssi_ewma_x16 = None;
    if wifi.was_connected {
        sync_wifi_fw_stats(net_device);
        wifi.was_connected = false;
        wifi.current_bssid = None;
        runtime.on_wifi_sta_disconnected();
    }
    let check = WifiDisconnectCheck {
        now_ms: now_u64,
        last_connected_ms: wifi.last_wifi_connected_ms,
        last_reconnect_ms: wifi.last_reconnect_attempt_ms,
        ota_active,
        reboot_scheduled: runtime.server.is_reboot_scheduled(),
        sta_idle: matches!(net_device.state(), StaState::Idle),
        reconnect_interval_ms: WIFI_RECONNECT_INTERVAL_MS,
        watchdog_ms: WIFI_DISCONNECT_WATCHDOG_MS,
    };
    match evaluate_wifi_disconnect(check) {
        Ok(WifiDisconnectAction::WatchdogReboot) => {
            reboot_after_psram_quiesce("[WATCHDOG] Wi-Fi disconnected > 90s", "; ");
        }
        Ok(WifiDisconnectAction::AttemptReconnect) => {
            wifi.last_reconnect_attempt_ms = now_u64;
            print_kcam_args(format_args!(
                concat!(
                    "[WIFI] Attempting reconnect to SSID ",
                    "'{}' (disconnected {}ms)..."
                ),
                wifi.ssid,
                now_u64.saturating_sub(wifi.last_wifi_connected_ms)
            ));
            let _ = net_device.connect(build_sta_config(wifi.ssid, wifi.pass, None), now_u64);
        }
        Ok(WifiDisconnectAction::Wait) | Err(_) => {
            if now_u64.saturating_sub(wifi.last_reconnect_attempt_ms) >= WIFI_RECONNECT_INTERVAL_MS
            {
                wifi.last_reconnect_attempt_ms = now_u64;
            }
        }
    }
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
#[allow(clippy::too_many_arguments)]
fn step_ip_mode_dhcp_or_static(
    iface: &mut smoltcp::iface::Interface,
    net_device: &mut FwWifiDriver,
    sockets: &mut smoltcp::iface::SocketSet<'_>,
    dhcp_handle: Option<smoltcp::iface::SocketHandle>,
    runtime: &mut FirmwareRuntime<'static>,
    wifi: &mut WifiSupervisorState,
    ota_active: bool,
    now_u64: u64,
) {
    use smoltcp::socket::dhcpv4;
    use smoltcp::wire::{IpAddress, IpCidr, Ipv4Address};

    if let Some(dh) = dhcp_handle {
        let dhcp_sock = sockets.get_mut::<dhcpv4::Socket>(dh);
        dhcp_sock.set_retry_config(dhcp_retry_config(
            now_u64.saturating_sub(wifi.last_ip_acquired_ms.max(wifi.connect_ms)),
        ));
        match dhcp_sock.poll() {
            Some(dhcpv4::Event::Configured(cfg)) => {
                let octets = cfg.address.address().octets();
                let prefix_len = cfg.address.prefix_len();
                iface.update_ip_addrs(|addrs| {
                    addrs.clear();
                    let _ = addrs.push(IpCidr::Ipv4(cfg.address));
                });
                let gw_octets = if let Some(router) = cfg.router {
                    let _ = iface.routes_mut().add_default_ipv4_route(router);
                    router.octets()
                } else {
                    iface.routes_mut().remove_default_ipv4_route();
                    [octets[0], octets[1], octets[2], 1]
                };
                let dhcp_ip = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
                wifi.current_ip_octets = Some(octets);
                wifi.current_gw_octets = Some(gw_octets);
                runtime.on_wifi_sta_connected();
                runtime.on_wifi_ip_confirmed(dhcp_ip);
                wifi.static_ip_arp_pending = false;
                wifi.ip_configured = true;
                wifi.last_ip_acquired_ms = now_u64;
                phy_set_max_tx_power_qdbm(WIFI_MAX_TX_POWER_QDBM);
                send_arp_announce(net_device, wifi.mac, octets, gw_octets);
                wifi.last_arp_announce_ms = now_u64;
                print_kcam_args(format_args!(
                    concat!(
                        "[NET] DHCP IP Configured: ",
                        "{}.{}.{}.{}/{} GW {}.{}.{}.{} (Port 80 x4 & Port 81 x2 Ready)"
                    ),
                    octets[0],
                    octets[1],
                    octets[2],
                    octets[3],
                    prefix_len,
                    gw_octets[0],
                    gw_octets[1],
                    gw_octets[2],
                    gw_octets[3]
                ));
            }
            Some(dhcpv4::Event::Deconfigured) => {
                iface.update_ip_addrs(|addrs| addrs.clear());
                iface.routes_mut().remove_default_ipv4_route();
                wifi.current_ip_octets = None;
                wifi.current_gw_octets = None;
                wifi.ip_configured = false;
                runtime.ip_confirmed = false;
                write_kcam_line("[NET] DHCP lease lost; awaiting renewal");
            }
            None => {}
        }
        if wifi.ip_configured {
            wifi.last_ip_acquired_ms = now_u64;
            wifi.last_dhcp_wait_diag_ms = now_u64;
        } else if net_device.is_connected() {
            let check = DhcpWaitCheck {
                now_ms: now_u64,
                last_ip_acquired_ms: wifi.last_ip_acquired_ms,
                last_diag_ms: wifi.last_dhcp_wait_diag_ms,
                ota_active,
                reboot_scheduled: runtime.server.is_reboot_scheduled(),
                diag_interval_ms: DHCP_WAIT_DIAG_INTERVAL_MS,
                watchdog_ms: DHCP_WAIT_WATCHDOG_MS,
            };
            match evaluate_dhcp_wait(check) {
                Ok(DhcpWaitAction::WatchdogReboot) => {
                    reboot_after_psram_quiesce(
                        "[WATCHDOG] DHCP lease not acquired within 90s",
                        "; ",
                    );
                }
                Ok(DhcpWaitAction::LogDiagnostics) => {
                    wifi.last_dhcp_wait_diag_ms = now_u64;
                    let (rx_pop, rx_ctrl, rx_next, head_w0, eof_mask, non_bcn, tx_ok, malf) =
                        net_device.take_rx_diag_snapshot();
                    let (pri_ok, fb_ok, rx_prot, prot_info) = net_device.extra_diag_counts();
                    let (eth_rx, bssid_rx, bssid_err, bssid_last, bssid_inv, bssid_nfu, inv_lens) =
                        net_device.bssid_rx_diag();
                    print_kcam_args(format_args!(
                        concat!(
                            "[DHCP-WAIT] tx_ok={} tx_fail={} sta_err={:?} ",
                            "last_data_rx={:?} rx_pop={} malf={} rx_ctrl=0x{:08x} rx_next=0x{:08x} ",
                            "head_w0=0x{:08x} eof=0x{:02x} non_bcn={:?} ",
                            "pri_ok={} fb_ok={} rx_prot={} prot={:?} ",
                            "eth_rx={} bssid_rx={} bssid_err={} bssid_last={:?} ",
                            "bssid_inv={} bssid_nfu={} inv_lens={:?}"
                        ),
                        tx_ok,
                        net_device.pending_eth_tx_failures(),
                        net_device.take_last_sta_error(),
                        net_device.take_last_connected_rx_info(),
                        rx_pop,
                        malf,
                        rx_ctrl,
                        rx_next,
                        head_w0,
                        eof_mask,
                        non_bcn,
                        pri_ok,
                        fb_ok,
                        rx_prot,
                        prot_info,
                        eth_rx,
                        bssid_rx,
                        bssid_err,
                        bssid_last,
                        bssid_inv,
                        bssid_nfu,
                        inv_lens
                    ));
                }
                Ok(DhcpWaitAction::Wait) | Err(_) => {}
            }
        }
    } else if !wifi.ip_configured {
        if let IpMode::Static(static_cfg) = wifi.ip_mode {
            let ip_octets = static_cfg.ip.octets();
            let gw_octets = static_cfg.gateway.octets();
            iface.update_ip_addrs(|addrs| {
                addrs.clear();
                let _ = addrs.push(IpCidr::new(
                    IpAddress::v4(ip_octets[0], ip_octets[1], ip_octets[2], ip_octets[3]),
                    static_cfg.prefix_len,
                ));
            });
            let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(
                gw_octets[0],
                gw_octets[1],
                gw_octets[2],
                gw_octets[3],
            ));
            wifi.current_ip_octets = Some(ip_octets);
            wifi.current_gw_octets = Some(gw_octets);
            if net_device.is_connected() {
                runtime.on_wifi_sta_connected();
            }
            wifi.static_ip_arp_pending = true;
            runtime.wifi_state = klipper_cam_fw::WifiStaState::ConnectedGotIp { ip: static_cfg.ip };
            runtime.server.set_active_ip(static_cfg.ip);
            runtime.webservers_started = true;
            wifi.ip_configured = true;
            wifi.last_ip_acquired_ms = now_u64;
            phy_set_max_tx_power_qdbm(WIFI_MAX_TX_POWER_QDBM);
            if net_device.is_connected() {
                send_arp_announce(net_device, wifi.mac, ip_octets, gw_octets);
                wifi.last_arp_announce_ms = now_u64;
            }
            print_kcam_args(format_args!(
                concat!(
                    "[NET] Static IP Configured: {}/{} ",
                    "GW {} (DHCP disabled; Port 80 x4 & Port 81 x2 Ready)"
                ),
                static_cfg.ip, static_cfg.prefix_len, static_cfg.gateway
            ));
        }
    }
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
#[allow(clippy::too_many_arguments)]
fn step_fallback_single_core_capture(
    fallback_i2s_cam: &mut Option<Esp32I2sCamera>,
    runtime: &mut FirmwareRuntime<'static>,
    iface: &mut smoltcp::iface::Interface,
    net_device: &mut FwWifiDriver,
    sockets: &mut smoltcp::iface::SocketSet<'_>,
    p80_states: &[Port80WorkerState; PORT80_SOCKET_COUNT],
    post_snapshot_refresh_at_ms: &mut Option<u64>,
    last_capture_ms: &mut u64,
    p81_stream_active: bool,
    ov2640_dma_ok: bool,
    ota_active: bool,
    now_u64: u64,
) {
    let p80_actively_sending = p80_states
        .iter()
        .any(|s| s.tx_len > 0 && !s.closing && s.close_deadline_ms.saturating_sub(now_u64) > 3_500);
    let capture_sched = SingleCoreCaptureSchedule {
        now_ms: now_u64,
        last_capture_ms: *last_capture_ms,
        post_snapshot_refresh_at_ms: *post_snapshot_refresh_at_ms,
        any_fresh_snap_wait: p80_states.iter().any(|s| s.fresh_snap_wait.is_some()),
        p80_actively_sending,
        p81_stream_active,
    };
    if ov2640_dma_ok
        && !ota_active
        && !runtime.server.is_reboot_scheduled()
        && capture_sched.is_capture_due()
    {
        *post_snapshot_refresh_at_ms = None;
        *last_capture_ms = now_u64;
        if let Some(ref mut hw_i2s_cam) = fallback_i2s_cam {
            if capture_live_hd_jpeg_with_diag(
                hw_i2s_cam,
                &mut runtime.server.camera,
                runtime.server.control_state.framesize,
                Some(&mut (iface, net_device, sockets)),
            )
            .is_ok()
            {
                *last_capture_ms = now_millis();
            }
        }
    }
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
#[allow(clippy::too_many_arguments)]
fn apply_pending_camera_controls<B: klipper_cam_fw::SccbBus, F: FrameSource>(
    runtime: &mut FirmwareRuntime<'static>,
    kept_sccb: &mut Option<B>,
    live_ov2640: &mut Option<Ov2640>,
    last_applied_ctrl: &mut klipper_cam_fw::CameraControlState,
    frame_src: &mut F,
    post_snapshot_refresh_at_ms: &mut Option<u64>,
    now_u64: u64,
) {
    match klipper_cam_fw::Core1PauseGuard::new(&XtensaCore1Park) {
        Err(_) => {
            write_uart_line("camera: Core 1 pause timed out; deferring /control update");
        }
        Ok(guard) => {
            let _pool_park = if FRAME_POOL.is_bound() {
                match FRAME_POOL.begin_park(ParkMode::InvalidateReady) {
                    Ok(pool_guard) => Some(pool_guard),
                    Err(_) => {
                        write_uart_line("camera: FRAME_POOL begin_park failed; deferring /control");
                        if guard.resume().is_err() {
                            log_core1_resume_timeout(" after /control update");
                        }
                        return;
                    }
                }
            } else {
                None
            };
            if let (Some(ref mut sccb), Some(ref mut ov)) = (kept_sccb, live_ov2640) {
                let mut applier = Ov2640ControlApplier(ov, sccb);
                let errs = runtime
                    .server
                    .reconcile_controls(&mut applier, last_applied_ctrl);
                for _ in 0..errs {
                    FW_STATS.inc_sccb_errors();
                }
            } else if let Some(ctrl) = runtime.server.take_pending_control_update() {
                *last_applied_ctrl = ctrl;
                last_applied_ctrl.quality_needs_reapply = false;
            } else {
                last_applied_ctrl.quality_needs_reapply = false;
            }
            frame_src.on_control_reset();
            drop(_pool_park);
            *post_snapshot_refresh_at_ms = Some(now_u64.saturating_add(150));
            if guard.resume().is_err() {
                log_core1_resume_timeout(" after /control update");
            }
        }
    }
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
#[allow(clippy::too_many_arguments)]
fn check_scheduled_reboot(
    runtime: &FirmwareRuntime<'static>,
    p80_states: &[Port80WorkerState; PORT80_SOCKET_COUNT],
    tcp80_handles: &[smoltcp::iface::SocketHandle; PORT80_SOCKET_COUNT],
    iface: &mut smoltcp::iface::Interface,
    net_device: &mut FwWifiDriver,
    sockets: &mut smoltcp::iface::SocketSet<'_>,
    reboot_scheduled_at_ms: &mut Option<u64>,
    now_u64: u64,
) {
    use esp_hal::delay::Delay;
    use smoltcp::socket::tcp::Socket as TcpSocket;

    let sched_ms = *reboot_scheduled_at_ms.get_or_insert(now_u64);
    let all_flushed = p80_states.iter().zip(tcp80_handles.iter()).all(|(st, &h)| {
        st.tx_off >= st.tx_len && sockets.get_mut::<TcpSocket>(h).send_queue() == 0
    });
    if should_execute_scheduled_reboot(all_flushed, now_u64, sched_ms, OTA_REBOOT_FORCE_TIMEOUT_MS)
        .unwrap_or(false)
    {
        let _ = poll_net_device(net_device, now_millis());
        let _ = iface.poll(smol_now(), net_device, sockets);
        net_device.flush_tx_burst();
        Delay::new().delay_millis(250);
        if runtime.server.last_ota_target_slot().is_some() {
            write_kcam_line(concat!(
                "[OTA] Flash complete, deasserting ",
                "PSRAM CS# and rebooting into updated slot..."
            ));
            quiesce_psram_and_software_reset();
        }
        reboot_after_psram_quiesce("[SETUP] Provisioning config saved", ", ");
    }
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn teardown_p81_owner<F: FrameSource>(
    p81: &mut Port81StreamProgress,
    p81_pinned_slot: &mut Option<F::Pin>,
    frame_src: &mut F,
    runtime: &FirmwareRuntime<'static>,
) {
    p81.clear_owner();
    if let Some(tok) = p81_pinned_slot.take() {
        frame_src.unpin_slot(tok);
    }
    runtime
        .server
        .stream_active_flag()
        .store(false, Ordering::Release);
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn step_p81_non_owner_socket(
    sock81: &mut smoltcp::socket::tcp::Socket<'_>,
    st: &mut Port81WorkerState,
    req_buf: &mut [u8],
    err_buf: &mut [u8],
    runtime: &mut FirmwareRuntime<'static>,
    now_u64: u64,
) -> bool {
    use klipper_cam_fw::{parse_http_request, HttpMethod};
    use smoltcp::socket::tcp::State as TcpState;

    if !sock81.is_open() {
        if matches!(sock81.state(), TcpState::TimeWait) {
            sock81.recycle_silent();
        }
        *st = Port81WorkerState::default();
        sock81.set_ack_delay(None);
        sock81.set_timeout(None);
        sock81.set_keep_alive(Some(smoltcp::time::Duration::from_millis(2_000)));
        let _ = sock81.listen(81);
        return false;
    }

    if sock81.is_active() {
        if st.conn_active_ms == 0 {
            st.conn_active_ms = now_u64;
        }
    } else {
        st.conn_active_ms = 0;
    }

    if st.closing {
        let finished_cleanly = matches!(sock81.state(), TcpState::TimeWait | TcpState::Closed);
        if !sock81.is_active() || finished_cleanly || now_u64 >= st.close_deadline_ms {
            if finished_cleanly {
                sock81.recycle_silent();
            } else {
                sock81.abort();
            }
            *st = Port81WorkerState::default();
        }
        return false;
    }

    let mut preempt_and_start = false;
    if sock81.can_recv() {
        if st.req_started_ms == 0 {
            st.req_started_ms = now_u64;
        }
        let avail = req_buf.len().saturating_sub(st.req_len);
        if avail > 0 {
            if let Ok(n) = sock81.recv_slice(&mut req_buf[st.req_len..st.req_len + avail]) {
                st.req_len += n;
            }
        }
        if let Ok(parsed) = parse_http_request(&req_buf[..st.req_len]) {
            let is_stream_get = parsed.method == HttpMethod::Get
                && (parsed.path == "/stream" || parsed.path == "/");
            if is_stream_get && runtime.server.control_state.role.is_stream_enabled() {
                preempt_and_start = true;
            } else {
                if let Ok(resp) =
                    runtime
                        .server
                        .handle_request(ServerPort::Stream, &parsed, err_buf)
                {
                    match sock81.send_slice(resp) {
                        Ok(sent) if sent == resp.len() => {}
                        Ok(_) | Err(_) => FW_STATS.inc_send_partial(),
                    }
                }
                sock81.close();
                st.enter_closing(now_u64);
            }
        } else if st.req_len >= req_buf.len() || matches!(sock81.state(), TcpState::CloseWait) {
            sock81.close();
            st.enter_closing(now_u64);
        }
    }

    if !preempt_and_start && !st.closing {
        let close_wait_empty = matches!(sock81.state(), TcpState::CloseWait) && !sock81.can_recv();
        if should_reap_p81_idle(
            st.conn_active_ms,
            now_u64,
            close_wait_empty,
            P81_IDLE_REAP_TIMEOUT_MS,
        )
        .unwrap_or(false)
        {
            sock81.abort();
            *st = Port81WorkerState::default();
        }
    }
    preempt_and_start
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
#[allow(clippy::too_many_arguments)]
fn preempt_and_start_p81_stream<F: FrameSource>(
    sockets: &mut smoltcp::iface::SocketSet<'_>,
    tcp81_handles: &[smoltcp::iface::SocketHandle; PORT81_SOCKET_COUNT],
    p81_states: &mut [Port81WorkerState; PORT81_SOCKET_COUNT],
    p81: &mut Port81StreamProgress,
    p81_hdr_buf: &mut [u8],
    p81_pinned_slot: &mut Option<F::Pin>,
    frame_src: &mut F,
    runtime: &mut FirmwareRuntime<'static>,
    idx: usize,
    now_u64: u64,
) {
    use klipper_cam_fw::StreamSessionGuard;
    use smoltcp::socket::tcp::Socket as TcpSocket;

    if let Some(prev_owner) = p81.owner {
        if prev_owner != idx {
            sockets
                .get_mut::<TcpSocket>(tcp81_handles[prev_owner])
                .abort();
            p81_states[prev_owner] = Port81WorkerState::default();
        }
    }
    teardown_p81_owner(p81, p81_pinned_slot, frame_src, runtime);

    let _ = frame_src.promote_ready_to_active();
    let tok = frame_src.pin_active_slot();
    let initial_jpeg_len = F::pin_info(&tok).len;
    runtime
        .server
        .camera
        .set_frame_size(runtime.server.control_state.framesize);

    let mut started_ok = false;
    if let Some(mut guard) = StreamSessionGuard::try_acquire(runtime.server.stream_active_flag()) {
        if let Ok(stream_hdr_len) = guard.write_stream_headers(p81_hdr_buf).map(|b| b.len()) {
            if let Ok(part_hdr_len) = guard
                .write_next_frame_header_only(initial_jpeg_len, &mut p81_hdr_buf[stream_hdr_len..])
                .map(|h| h.len())
            {
                p81.arm_frame(stream_hdr_len + part_hdr_len, initial_jpeg_len);
                started_ok = true;
            }
        }
        if started_ok {
            core::mem::forget(guard);
        }
    }

    let sock81 = sockets.get_mut::<TcpSocket>(tcp81_handles[idx]);
    if started_ok {
        FW_STATS.inc_p81_frames_sent();
        p81.owner = Some(idx);
        p81_states[idx] = Port81WorkerState::default();
        enqueue_hdr_and_payload_zero_copy(
            sock81,
            &p81_hdr_buf[..p81.hdr_len],
            frame_src.slot_bytes(&tok),
            &mut p81.tx_off,
            TCP_MAX_INFLIGHT_BYTES,
            TCP_ENQUEUE_CHUNK_BYTES,
        );
        if p81.tx_off < p81.tx_len {
            *p81_pinned_slot = Some(tok);
        } else {
            frame_src.unpin_slot(tok);
        }
        p81.last_send_ms = now_u64;
        p81.last_tx_progress_ms = now_u64;
        p81.last_send_queue = sock81.send_queue();
    } else {
        frame_src.unpin_slot(tok);
        sock81.close();
        p81_states[idx].enter_closing(now_u64);
    }
}

#[cfg(target_arch = "xtensa")]
#[cfg_attr(target_arch = "xtensa", link_section = ".hot.text")]
#[allow(clippy::too_many_arguments)]
fn step_p81_owner_hot<F: FrameSource>(
    iface: &mut smoltcp::iface::Interface,
    net_device: &mut FwWifiDriver,
    sockets: &mut smoltcp::iface::SocketSet<'_>,
    sock_handle: smoltcp::iface::SocketHandle,
    p81: &mut Port81StreamProgress,
    p81_hdr_buf: &mut [u8],
    p81_drain_buf: &mut [u8],
    p81_pinned_slot: &mut Option<F::Pin>,
    frame_src: &mut F,
    runtime: &mut FirmwareRuntime<'static>,
    fallback_i2s_cam: &mut Option<Esp32I2sCamera>,
    ov2640_dma_ok: bool,
    ota_active: bool,
    p80_pending: bool,
    last_burst_turn: &mut BurstTurn,
    now_u64: u64,
) -> bool {
    use klipper_cam_fw::write_mjpeg_part_header;
    use smoltcp::socket::tcp::Socket as TcpSocket;

    let mut enqueued_more = false;
    let all_enqueued = {
        let sock81 = sockets.get_mut::<TcpSocket>(sock_handle);
        if sock81.can_recv() {
            let _ = sock81.recv_slice(p81_drain_buf);
        }
        if p81.tx_off < p81.tx_len {
            if let Some(ref tok) = p81_pinned_slot {
                if let Some(plan) =
                    select_fair_p80_p81_burst(*last_burst_turn, p80_pending, true, false)
                {
                    if plan.turn == BurstTurn::Port81 {
                        let prev_off = p81.tx_off;
                        enqueue_hdr_and_payload_zero_copy(
                            sock81,
                            &p81_hdr_buf[..p81.hdr_len],
                            frame_src.slot_bytes(tok),
                            &mut p81.tx_off,
                            plan.max_inflight_bytes,
                            plan.chunk_bytes,
                        );
                        *last_burst_turn = BurstTurn::Port81;
                        if p81.tx_off != prev_off {
                            p81.last_tx_progress_ms = now_u64;
                            p81.last_send_queue = sock81.send_queue();
                            enqueued_more = true;
                        }
                    }
                }
            }
        }
        p81.tx_off >= p81.tx_len
    };

    if all_enqueued {
        if let Some(tok) = p81_pinned_slot.take() {
            frame_src.unpin_slot(tok);
        }
    }

    let mut p81_q: usize;
    let can_coalesce_next = {
        let s = sockets.get_mut::<TcpSocket>(sock_handle);
        p81_q = s.send_queue();
        can_coalesce_next_p81_frame(
            all_enqueued,
            frame_src.has_new_ready(),
            s.can_send(),
            p81_q,
            P81_PIPELINE_LOW_WATER_BYTES,
        )
        .unwrap_or(false)
    };

    let mut flushed_p81 = false;
    if enqueued_more && !can_coalesce_next {
        feed_rtc_wdt();
        poll_net_burst(iface, net_device, sockets);
        feed_rtc_wdt();
        flushed_p81 = true;
    }

    let tx_drained = if can_coalesce_next {
        true
    } else {
        let sock81 = sockets.get_mut::<TcpSocket>(sock_handle);
        p81_q = sock81.send_queue();
        all_enqueued && sock81.can_send() && p81_q <= P81_PIPELINE_LOW_WATER_BYTES
    };

    if tx_drained {
        if let Some(tok) = p81_pinned_slot.take() {
            frame_src.unpin_slot(tok);
        }
        let seq_before_capture = frame_src.frame_seq();
        if !CORE1_ACTIVE.load(Ordering::Acquire)
            && ov2640_dma_ok
            && !frame_src.has_new_ready()
            && !ota_active
            && !runtime.server.is_reboot_scheduled()
        {
            if let Some(ref mut hw_i2s_cam) = fallback_i2s_cam {
                let _ = capture_live_hd_jpeg_with_diag(
                    hw_i2s_cam,
                    &mut runtime.server.camera,
                    runtime.server.control_state.framesize,
                    Some(&mut (iface, net_device, sockets)),
                );
            }
        }

        if should_send_next_stream_frame(
            frame_src,
            seq_before_capture,
            ov2640_dma_ok,
            now_u64,
            p81.last_send_ms,
            SYNTHETIC_STREAM_INTERVAL_MS,
        )
        .unwrap_or(false)
        {
            let tok = frame_src.pin_active_slot();
            let jpeg_len = F::pin_info(&tok).len;
            runtime
                .server
                .camera
                .set_frame_size(runtime.server.control_state.framesize);
            if let Ok(part_hdr_len) =
                write_mjpeg_part_header(jpeg_len, p81_hdr_buf).map(|h| h.len())
            {
                FW_STATS.inc_p81_frames_sent();
                p81.arm_frame(part_hdr_len, jpeg_len);
                {
                    let sock81 = sockets.get_mut::<TcpSocket>(sock_handle);
                    enqueue_hdr_and_payload_zero_copy(
                        sock81,
                        &p81_hdr_buf[..p81.hdr_len],
                        frame_src.slot_bytes(&tok),
                        &mut p81.tx_off,
                        TCP_MAX_INFLIGHT_BYTES,
                        TCP_ENQUEUE_CHUNK_BYTES,
                    );
                    *last_burst_turn = BurstTurn::Port81;
                    let sent_ms = now_millis();
                    p81.last_send_ms = sent_ms;
                    p81.last_tx_progress_ms = sent_ms;
                    p81_q = sock81.send_queue();
                    p81.last_send_queue = p81_q;
                }
                if p81.tx_off < p81.tx_len {
                    *p81_pinned_slot = Some(tok);
                } else {
                    frame_src.unpin_slot(tok);
                }
                feed_rtc_wdt();
                poll_net_burst(iface, net_device, sockets);
                feed_rtc_wdt();
                flushed_p81 = true;
            } else {
                frame_src.unpin_slot(tok);
            }
        }
    }

    if enqueued_more && !flushed_p81 {
        feed_rtc_wdt();
        poll_net_burst(iface, net_device, sockets);
        feed_rtc_wdt();
    }
    p81.tx_off < p81.tx_len && sockets.get::<TcpSocket>(sock_handle).can_send()
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn log_server_heartbeat<F: FrameSource>(
    now_u64: u64,
    connected: bool,
    stream_active: bool,
    frame_src: &F,
) {
    let pool_stats = FRAME_POOL.stats();
    print_kcam_args(format_args!(
        concat!(
            "Heartbeat: uptime={}ms connected={} ",
            "stream_active={} frame_seq={} last_jpeg={}B ",
            "c1_pushed={} c1_dropped={} ota_err={} c1_to={} vsync_to={}"
        ),
        now_u64,
        connected,
        stream_active,
        frame_src.frame_seq(),
        frame_src.active_len(),
        pool_stats.frames_committed,
        pool_stats.frames_aborted,
        OTA_FLASH_ERRORS.load(Ordering::Relaxed),
        CORE1_SYNC_TIMEOUTS.load(Ordering::Relaxed),
        VSYNC_TIMEOUTS.load(Ordering::Relaxed)
    ));
}

#[cfg(target_arch = "xtensa")]
#[cold]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".cold.text")]
fn start_core1_producer_if_enabled(
    ov2640_dma_ok: bool,
    cpu_ctrl_peri: esp_hal::peripherals::CPU_CTRL<'static>,
    p80: &mut P80SharedState,
) {
    if OTA_ONLY_MODE || !ov2640_dma_ok {
        return;
    }
    let mut cpu_ctrl = CpuControl::new(cpu_ctrl_peri);
    if let Some(app_stack) = APP_CORE_STACK.take() {
        let stack_bytes = core::mem::size_of::<Stack<8192>>();
        let stack_raw_mut = core::ptr::from_mut(app_stack).cast::<u8>();
        // JUSTIFICATION: Paint 0xA5 canary across the 8 KB Core 1 stack
        // prior to booting APP_CPU so `/status` can measure live stack HWM.
        // SAFETY:
        // 1. Preconditions: `stack_raw_mut` points to 8192-byte static stack.
        // 2. Alignment: `Stack<8192>` is 16-byte aligned; `u8` requires 1.
        // 3. Provenance & Lifetime: Static `.bss` storage valid for `'static`.
        // 4. Aliasing: Core 1 is still parked in reset before start_app_core.
        // 5. Volatile Semantics: `paint_stack_sentinel` uses `write_volatile`.
        // 6. Panic Safety: Bounded byte loop cannot panic or unwind.
        unsafe {
            paint_stack_sentinel(stack_raw_mut, stack_bytes);
        }
        CORE1_ACTIVE.store(true, Ordering::Release);
        // `esp-hal`'s `start_core1()` calls `flush_cache(Cpu::AppCpu)` without
        // writeback; flush both `POOL0` and `POOL1` back to PSRAM and disable
        // `APP_CACHE` first so zero boot-time `POOL1` PSRAM writes are lost.
        if psram_mode_uses_shared_app_cache(FW_PSRAM_VADDR_MODE) {
            core::sync::atomic::fence(Ordering::SeqCst);
            writeback_esp32_psram_cache();
            core::sync::atomic::fence(Ordering::SeqCst);
            disable_app_cache_for_shared_start_core1();
        }
        if let Ok(guard) = cpu_ctrl.start_app_core(app_stack, || core1_camera_producer_loop()) {
            // CRITICAL: Never drop AppCoreGuard or esp-hal parks APP_CPU!
            core::mem::forget(guard);
            p80.core1_stack_base = APP_CORE_STACK.raw_ptr().cast::<u8>();
            p80.core1_stack_len = stack_bytes;
            write_kcam_line("[CORE1] APP_CPU continuous I2S0 camera producer started");
        } else {
            enable_app_cache_for_shared_psram();
            CORE1_ACTIVE.store(false, Ordering::Release);
        }
    }
}

#[cfg(target_arch = "xtensa")]
#[inline(never)]
fn p80_socket_is_yielding_sporadic(
    st: &Port80WorkerState,
    snap_sporadic_mask: u8,
    idx: usize,
    p81_tx_busy: bool,
    now_u64: u64,
) -> bool {
    idx < 8
        && p80_sporadic_snapshot_is_yielding(
            st.is_snapshot,
            (snap_sporadic_mask & (1u8 << idx)) != 0,
            p81_tx_busy,
            st.tx_started_ms,
            now_u64,
        )
}

#[cfg(target_arch = "xtensa")]
#[inline(never)]
fn scan_p80_tx_flags(
    p80_states: &[Port80WorkerState; PORT80_SOCKET_COUNT],
    tcp80_handles: &[smoltcp::iface::SocketHandle; PORT80_SOCKET_COUNT],
    sockets: &smoltcp::iface::SocketSet<'_>,
    p80: &P80SharedState,
    now_u64: u64,
) -> (bool, bool, bool) {
    use smoltcp::socket::tcp::Socket as TcpSocket;

    let (mut tx_active, mut enqueue_pending, mut ctrl_tx_active) = (false, false, false);
    for (idx, (st_done, &handle)) in p80_states.iter().zip(tcp80_handles.iter()).enumerate() {
        if st_done.tx_len == 0 || st_done.closing {
            continue;
        }
        tx_active = true;
        if !st_done.is_snapshot {
            ctrl_tx_active = true;
        }
        if !enqueue_pending
            && st_done.tx_off < st_done.tx_len
            && !p80_socket_is_yielding_sporadic(
                st_done,
                p80.snap_sporadic_mask,
                idx,
                p80.p81_tx_busy,
                now_u64,
            )
            && sockets.get::<TcpSocket>(handle).can_send()
        {
            enqueue_pending = true;
        }
    }
    (tx_active, enqueue_pending, ctrl_tx_active)
}

// DEVIATION R2-9, R2-10, R4-2, R8-8, R9-1, R9-2: Xtensa main server orchestrator retains the non-terminating firmware loop and hardware RNG seed read under S-4. Approved by user on 2026-12-14.
#[cfg(target_arch = "xtensa")]
#[allow(clippy::too_many_arguments)]
#[inline(never)]
#[cfg_attr(target_arch = "xtensa", link_section = ".hot.text")]
fn run_post_wifi_server_loop<B: klipper_cam_fw::SccbBus>(
    net_device: &'static mut FwWifiDriver,
    mac: [u8; 6],
    ssid: &'static str,
    pass: &'static str,
    mut flash_adapter: EspFlashAdapter<'static>,
    mut kept_sccb: Option<B>,
    mut live_ov2640: Option<Ov2640>,
    ov2640_dma_ok: bool,
    cpu_ctrl_peri: esp_hal::peripherals::CPU_CTRL<'static>,
) -> ! {
    use esp_hal::delay::Delay;
    use klipper_cam_fw::{AddbaBudget, RoamBackoff, WeakLinkTimer};
    use smoltcp::iface::{Config as IfaceConfig, Interface as NetInterface, SocketSet};
    use smoltcp::socket::dhcpv4;
    use smoltcp::socket::tcp::{
        Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState,
    };
    use smoltcp::wire::{EthernetAddress, HardwareAddress};

    let delay = Delay::new();
    record_boot_breadcrumb_post_wifi(5, 0, 0);
    phy_set_max_tx_power_qdbm(WIFI_MAX_TX_POWER_QDBM);

    print_kcam_args(format_args!(
        concat!(
            "[WIFI] Connecting to SSID '{}' ",
            "(MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x})..."
        ),
        ssid, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    ));
    let _ = FIRMWARE_RUNTIME.with_mut(FirmwareRuntime::on_wifi_sta_start);

    let mut attempts: u8 = 1;
    let mut boot_connected = connect_strongest_ap(&mut *net_device, ssid, pass, 25_000);
    if boot_connected.is_err() {
        delay.delay_millis(250);
        attempts = 2;
        boot_connected = connect_strongest_ap(&mut *net_device, ssid, pass, 25_000);
    }
    if let Err((last_sta_state, last_sta_err, elapsed_ms)) = boot_connected {
        if cfg!(feature = "provisioning-ap") {
            let state_code = sta_state_code(last_sta_state);
            let reset_low = (BOOT_RESET_REASON.load(Ordering::Relaxed) as u8) & 0x0F;
            let aid_diag = (sta_error_code(last_sta_err) << 4) | u16::from(reset_low);
            record_boot_breadcrumb_post_wifi(7, state_code, aid_diag);
            print_kcam_args(format_args!(
                concat!(
                    "[SETUP] STA association failed after {} attempts ",
                    "(last_elapsed={}ms, state={:?}, sta_err={:?}, rst={}); ",
                    "falling back to SoftAP Setup Mode ({}s idle retry)"
                ),
                attempts,
                elapsed_ms,
                last_sta_state,
                last_sta_err,
                reset_low,
                AP_FALLBACK_IDLE_RETRY_MS / 1000
            ));
            run_provisioning_ap_loop(net_device, mac, ssid, true, flash_adapter);
        }
    }

    let Some(PsramBuffers {
        p80_rx_bufs,
        p80_tx_bufs,
        p80_hdr_bufs: mut p80_hdr_bufs_owned,
        p80_resp_bufs: mut p80_resp_bufs_owned,
        tcp81_rx_bufs,
        tcp81_tx_bufs,
        free_psram_bytes,
    }) = PSRAM_BUFFERS.take()
    else {
        quiesce_psram_and_software_reset();
    };
    let [p80_rx0, p80_rx1, p80_rx2, p80_rx3, p80_rx4, p80_rx5] = p80_rx_bufs;
    let [p80_tx0, p80_tx1, p80_tx2, p80_tx3, p80_tx4, p80_tx5] = p80_tx_bufs;
    let [tcp81_rx0, tcp81_rx1, tcp81_rx2] = tcp81_rx_bufs;
    let [tcp81_tx0, tcp81_tx1, tcp81_tx2] = tcp81_tx_bufs;
    let Ok(mut frame_src_owned) =
        FwFrameSource::new(&FRAME_POOL, &klipper_cam_fw::SYNTHETIC_HD_JFIF_FRAME)
    else {
        quiesce_psram_and_software_reset();
    };
    let frame_src = &mut frame_src_owned;
    let p80_hdr_bufs = &mut p80_hdr_bufs_owned;
    let p80_resp_bufs = &mut p80_resp_bufs_owned;

    let Some(mut runtime_owned) = FIRMWARE_RUNTIME.take() else {
        quiesce_psram_and_software_reset();
    };
    let runtime = &mut runtime_owned;

    let initial_bssid: Option<[u8; 6]> = boot_connected.ok().map(|info| info.bssid);
    match boot_connected {
        Ok(info) => {
            record_boot_breadcrumb_post_wifi(6, info.channel, info.aid);
            print_kcam_args(format_args!(
                "[WIFI] Connected to AP (channel {}, aid {})",
                info.channel, info.aid
            ));
            runtime.on_wifi_sta_connected();
        }
        Err((last_state, last_err, elapsed_ms)) => {
            let state_code = sta_state_code(last_state);
            let reset_low = (BOOT_RESET_REASON.load(Ordering::Relaxed) as u8) & 0x0F;
            let aid_diag = (sta_error_code(last_err) << 4) | u16::from(reset_low);
            record_boot_breadcrumb_post_wifi(7, state_code, aid_diag);
            print_kcam_args(format_args!(
                concat!(
                    "[WIFI] Initial connect warning/timeout ",
                    "(elapsed={}ms, state={:?}, err={:?}); will retry in loop"
                ),
                elapsed_ms, last_state, last_err
            ));
            runtime.on_wifi_sta_disconnected();
        }
    }

    let ip_mode = runtime.config.ip_mode();
    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(mac)));
    // WDEV_RND_REG (`wdev_reg.h:19`: 0x6003_5144 APB / 0x3FF7_5144 DPORT alias)
    const RNG_DATA_REG: *const u32 = 0x3FF7_5144 as *const u32;
    // JUSTIFICATION: Read hardware random number generator for smoltcp seed.
    // SAFETY: RNG_DATA_REG is a valid MMIO register mapped to APB bus.
    let hw_rng_lo = unsafe { core::ptr::read_volatile(RNG_DATA_REG) } as u64;
    // JUSTIFICATION: Read hardware random number generator for smoltcp seed.
    // SAFETY: RNG_DATA_REG is a valid MMIO register mapped to APB bus.
    let hw_rng_hi = unsafe { core::ptr::read_volatile(RNG_DATA_REG) } as u64;
    let boot_us = esp_hal::time::Instant::now()
        .duration_since_epoch()
        .as_micros();
    iface_cfg.random_seed = ((hw_rng_hi << 32) | hw_rng_lo) ^ boot_us ^ 0x9E37_79B9_7F4A_7C15;
    let mut iface = NetInterface::new(iface_cfg, &mut *net_device, smol_now());

    let Some(socket_storage) = SOCKET_STORAGE.take() else {
        quiesce_psram_and_software_reset();
    };
    let mut sockets = SocketSet::new(&mut socket_storage[..]);

    let dhcp_handle = match ip_mode {
        IpMode::Dhcp => {
            let mut dhcp_sock = dhcpv4::Socket::new();
            dhcp_sock.set_retry_config(dhcp_retry_config(0));
            Some(sockets.add(dhcp_sock))
        }
        IpMode::Static(_) => None,
    };
    let tcp80_handles: [smoltcp::iface::SocketHandle; PORT80_SOCKET_COUNT] = [
        sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(p80_rx0),
            TcpSocketBuffer::new(p80_tx0),
        )),
        sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(p80_rx1),
            TcpSocketBuffer::new(p80_tx1),
        )),
        sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(p80_rx2),
            TcpSocketBuffer::new(p80_tx2),
        )),
        sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(p80_rx3),
            TcpSocketBuffer::new(p80_tx3),
        )),
        sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(p80_rx4),
            TcpSocketBuffer::new(p80_tx4),
        )),
        sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(p80_rx5),
            TcpSocketBuffer::new(p80_tx5),
        )),
    ];
    for &h80 in &tcp80_handles {
        let s80 = sockets.get_mut::<TcpSocket>(h80);
        s80.set_nagle_enabled(false);
        s80.set_ack_delay(None);
        s80.set_timeout(None);
        s80.set_keep_alive(Some(smoltcp::time::Duration::from_millis(2_000)));
        let _ = s80.listen(80);
    }
    let Some(p80_states) = P80_STATES.take() else {
        quiesce_psram_and_software_reset();
    };
    let mut p80_snap_pins: [Option<FwFramePin>; PORT80_SOCKET_COUNT] =
        [const { None }; PORT80_SOCKET_COUNT];

    let tcp81_handles: [smoltcp::iface::SocketHandle; PORT81_SOCKET_COUNT] = [
        sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(tcp81_rx0),
            TcpSocketBuffer::new(tcp81_tx0),
        )),
        sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(tcp81_rx1),
            TcpSocketBuffer::new(tcp81_tx1),
        )),
        sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(tcp81_rx2),
            TcpSocketBuffer::new(tcp81_tx2),
        )),
    ];
    if !OTA_ONLY_MODE {
        for &h81 in &tcp81_handles {
            let s81 = sockets.get_mut::<TcpSocket>(h81);
            s81.set_nagle_enabled(false);
            s81.set_ack_delay(None);
            s81.set_timeout(None);
            s81.set_keep_alive(Some(smoltcp::time::Duration::from_millis(2_000)));
            let _ = s81.listen(81);
        }
    }
    let Some(p81_req_bufs) = P81_REQ_BUFS.take() else {
        quiesce_psram_and_software_reset();
    };
    let Some(p81_states) = P81_STATES.take() else {
        quiesce_psram_and_software_reset();
    };
    let Some(p81_hdr_buf) = P81_HDR_BUF.take() else {
        quiesce_psram_and_software_reset();
    };
    let Some(p81_err_buf) = P81_ERR_BUF.take() else {
        quiesce_psram_and_software_reset();
    };
    let Some(p81_drain_buf) = P81_DRAIN_BUF.take() else {
        quiesce_psram_and_software_reset();
    };

    let boot_now = now_millis();
    let mut wifi = WifiSupervisorState {
        mac,
        ssid,
        pass,
        ip_mode,
        is_static_mode: matches!(ip_mode, IpMode::Static(_)),
        current_bssid: initial_bssid,
        was_connected: net_device.is_connected(),
        ip_configured: false,
        current_ip_octets: None,
        current_gw_octets: None,
        static_ip_arp_pending: false,
        connect_ms: boot_now,
        last_ip_acquired_ms: boot_now,
        last_dhcp_wait_diag_ms: boot_now,
        last_wifi_connected_ms: boot_now,
        last_reconnect_attempt_ms: boot_now,
        last_heartbeat_ms: boot_now,
        last_arp_announce_ms: boot_now,
        last_mac_hw_ms: 0,
        last_pwctrl_ms: boot_now,
        last_rollback_retry_ms: 0,
        weak_link_timer: WeakLinkTimer::new(),
        roam_rssi_ewma_x16: None,
        last_roam_check_ms: boot_now,
        last_roam_scan_ms: None,
        roam_backoff: RoamBackoff::new(),
        roam_scan: IncrementalRoamScan::new(),
        addba_budget: AddbaBudget::new(),
        last_addba_err_log_ms: 0,
        last_logged_addba_st: None,
        last_logged_ba_active: false,
        last_logged_a_fail: 0,
        has_logged_ampdu: false,
        last_ampdu_log_ms: 0,
    };
    let mut p80 = P80SharedState {
        ota_active_owner: None,
        ota_session: None,
        reboot_scheduled_at_ms: None,
        post_snapshot_refresh_at_ms: None,
        last_snapshot_start_ms: 0,
        p81_streaming: false,
        p81_tx_busy: false,
        last_burst_turn: BurstTurn::Port81,
        snap_sporadic_mask: 0,
        free_psram_bytes,
        core1_stack_base: core::ptr::null(),
        core1_stack_len: 0,
        core1_hwm_cache: StackHwmCache::new(),
    };
    let mut p81 = Port81StreamProgress::new(boot_now);
    let mut p81_pinned_slot: Option<FwFramePin> = None;
    let mut last_capture_ms = boot_now;
    let mut last_applied_ctrl = klipper_cam_fw::CameraControlState::new_default();

    start_core1_producer_if_enabled(ov2640_dma_ok, cpu_ctrl_peri, &mut p80);
    let mut fallback_i2s_cam = if !OTA_ONLY_MODE && !CORE1_ACTIVE.load(Ordering::Acquire) {
        HW_I2S_CAM.take()
    } else {
        None
    };

    loop {
        let loop_t0 = ccount();
        feed_rtc_wdt();
        let now_u64 = now_millis();
        let net_poll_t0 = ccount();
        let _ = poll_net_device(net_device, now_u64);
        FW_STATS.add_c0_net_cycles(ccount().wrapping_sub(net_poll_t0));

        if net_device.is_connected() {
            if !wifi.was_connected {
                handle_wifi_reconnected(net_device, runtime, &mut wifi, &mut p81, now_u64);
            }
            wifi.last_wifi_connected_ms = now_u64;
            if now_u64.saturating_sub(wifi.last_mac_hw_ms) >= MAC_HW_STATS_INTERVAL_MS {
                wifi.last_mac_hw_ms = now_u64;
                sync_wifi_fw_stats(net_device);
            }
            step_wifi_ampdu_and_roam(
                net_device,
                runtime,
                &mut wifi,
                &mut p81,
                p80.ota_active_owner.is_some(),
                now_u64,
            );
        } else {
            handle_wifi_disconnected(
                net_device,
                runtime,
                &mut wifi,
                p80.ota_active_owner.is_some(),
                now_u64,
            );
        }

        poll_net_burst(&mut iface, net_device, &mut sockets);

        if dhcp_handle.is_some() || !wifi.ip_configured {
            step_ip_mode_dhcp_or_static(
                &mut iface,
                net_device,
                &mut sockets,
                dhcp_handle,
                runtime,
                &mut wifi,
                p80.ota_active_owner.is_some(),
                now_u64,
            );
        }

        if net_device.is_connected()
            && is_arp_announce_due(
                now_u64,
                wifi.connect_ms,
                wifi.last_arp_announce_ms,
                ARP_FAST_INTERVAL_MS,
                ARP_STEADY_INTERVAL_MS,
            )
            .unwrap_or(false)
        {
            if let Some((ip_octets, gw_octets)) = wifi.current_ip_octets.zip(wifi.current_gw_octets)
            {
                wifi.last_arp_announce_ms = now_u64;
                send_arp_announce(&mut *net_device, wifi.mac, ip_octets, gw_octets);
            }
        }

        if !CORE1_ACTIVE.load(Ordering::Acquire) {
            step_fallback_single_core_capture(
                &mut fallback_i2s_cam,
                runtime,
                &mut iface,
                net_device,
                &mut sockets,
                p80_states,
                &mut p80.post_snapshot_refresh_at_ms,
                &mut last_capture_ms,
                p81.owner.is_some(),
                ov2640_dma_ok,
                p80.ota_active_owner.is_some(),
                now_u64,
            );
        }

        let p80_t0 = ccount();
        let p80_net0 = FW_STATS.c0_net_cycles();
        p80.p81_streaming = p81.owner.is_some();
        let mut p80_did_work = false;
        let mut active_p80_sockets: u8 = 0;
        for handle in &tcp80_handles {
            if sockets.get::<TcpSocket>(*handle).is_active() {
                active_p80_sockets = active_p80_sockets.saturating_add(1);
            }
        }
        let ka_ctx = HttpKeepAliveContext::new(P80_KEEP_ALIVE_POLICY, active_p80_sockets, now_u64);
        if P80_KEEP_ALIVE_POLICY.is_saturated(active_p80_sockets)
            && try_preempt_idle_p80_victim(
                &mut sockets,
                &tcp80_handles,
                p80_states,
                &mut p80_snap_pins,
                frame_src,
                ka_ctx,
                now_u64,
            )
        {
            p80_did_work = true;
        }
        for idx in 0..PORT80_SOCKET_COUNT {
            let (did_flash_op, did_tx_enqueue) = {
                let sock80 = sockets.get_mut::<TcpSocket>(tcp80_handles[idx]);
                step_p80_socket_hot(
                    sock80,
                    idx,
                    &mut p80_states[idx],
                    p80_hdr_bufs[idx],
                    p80_resp_bufs[idx],
                    &mut p80_snap_pins[idx],
                    &mut p80,
                    frame_src,
                    runtime,
                    net_device,
                    &mut wifi,
                    &mut flash_adapter,
                    ka_ctx,
                    now_u64,
                )
            };
            if did_flash_op {
                poll_net_burst(&mut iface, net_device, &mut sockets);
            }
            if did_tx_enqueue {
                p80_did_work = true;
            }
        }
        let (p80_tx_active, p80_enqueue_pending, p80_ctrl_tx_active) =
            scan_p80_tx_flags(p80_states, &tcp80_handles, &sockets, &p80, now_u64);
        let p80_nested = FW_STATS.c0_net_cycles().wrapping_sub(p80_net0);
        let p80_excl = u64::from(ccount().wrapping_sub(p80_t0)).saturating_sub(p80_nested);
        FW_STATS.add_c0_p80_cycles(p80_excl.min(u64::from(u32::MAX)) as u32);

        if !p81.is_mid_frame(p81_pinned_slot.is_some())
            && superloop_tick_is_fresh_for_housekeeping(ccount().wrapping_sub(loop_t0))
        {
            poll_deferred_rollback_cancel(
                runtime,
                &mut flash_adapter,
                now_u64,
                &mut wifi.last_rollback_retry_ms,
            );
        }

        if (p80_did_work || p80_tx_active)
            && superloop_tick_has_burst_budget(ccount().wrapping_sub(loop_t0))
        {
            poll_net_burst(&mut iface, net_device, &mut sockets);
        }
        if !p80_ctrl_tx_active
            && (runtime.server.has_pending_control_update()
                || last_applied_ctrl.quality_needs_reapply)
        {
            apply_pending_camera_controls(
                runtime,
                &mut kept_sccb,
                &mut live_ov2640,
                &mut last_applied_ctrl,
                frame_src,
                &mut p80.post_snapshot_refresh_at_ms,
                now_u64,
            );
        }

        if runtime.server.is_reboot_scheduled() {
            check_scheduled_reboot(
                runtime,
                p80_states,
                &tcp80_handles,
                &mut iface,
                net_device,
                &mut sockets,
                &mut p80.reboot_scheduled_at_ms,
                now_u64,
            );
        }

        if !OTA_ONLY_MODE {
            let p81_t0 = ccount();
            let p81_net0 = FW_STATS.c0_net_cycles();
            let mut p81_aborted_this_tick: Option<usize> = None;
            p80.p81_tx_busy = false;
            if let Some(owner) = p81.owner {
                let sock = sockets.get_mut::<TcpSocket>(tcp81_handles[owner]);
                let snap = Port81OwnerSnapshot {
                    is_open: sock.is_open(),
                    is_active: sock.is_active(),
                    may_send: sock.may_send(),
                    stream_enabled: runtime.server.control_state.role.is_stream_enabled(),
                    in_closing_or_closed_state: matches!(
                        sock.state(),
                        TcpState::CloseWait
                            | TcpState::TimeWait
                            | TcpState::Closed
                            | TcpState::Closing
                            | TcpState::LastAck
                    ),
                    in_clean_closed_state: matches!(
                        sock.state(),
                        TcpState::TimeWait | TcpState::Closed
                    ),
                    send_queue: sock.send_queue(),
                    now_ms: now_u64,
                };
                match evaluate_p81_owner_health(&mut p81, snap) {
                    Ok(
                        action @ (Port81OwnerHealth::DisconnectRecycle
                        | Port81OwnerHealth::DisconnectAbort),
                    ) => {
                        if matches!(action, Port81OwnerHealth::DisconnectRecycle) {
                            sock.recycle_silent();
                        } else {
                            sock.abort();
                        }
                        p81_aborted_this_tick = Some(owner);
                        p81_states[owner] = Port81WorkerState::default();
                        teardown_p81_owner(&mut p81, &mut p81_pinned_slot, frame_src, runtime);
                    }
                    Ok(Port81OwnerHealth::Healthy) | Err(_) => {}
                }
            }

            for idx in 0..PORT81_SOCKET_COUNT {
                if p81_aborted_this_tick == Some(idx) {
                    continue;
                }
                if p81.owner == Some(idx) {
                    if superloop_tick_has_burst_budget(ccount().wrapping_sub(loop_t0)) {
                        p80.p81_tx_busy = step_p81_owner_hot(
                            &mut iface,
                            net_device,
                            &mut sockets,
                            tcp81_handles[idx],
                            &mut p81,
                            p81_hdr_buf,
                            p81_drain_buf,
                            &mut p81_pinned_slot,
                            frame_src,
                            runtime,
                            &mut fallback_i2s_cam,
                            ov2640_dma_ok,
                            p80.ota_active_owner.is_some(),
                            p80_enqueue_pending,
                            &mut p80.last_burst_turn,
                            now_u64,
                        );
                    } else {
                        p80.p81_tx_busy = p81.tx_off < p81.tx_len
                            && sockets.get::<TcpSocket>(tcp81_handles[idx]).can_send();
                    }
                } else {
                    let preempt_and_start = {
                        let sock81 = sockets.get_mut::<TcpSocket>(tcp81_handles[idx]);
                        step_p81_non_owner_socket(
                            sock81,
                            &mut p81_states[idx],
                            &mut p81_req_bufs[idx],
                            p81_err_buf,
                            runtime,
                            now_u64,
                        )
                    };
                    if preempt_and_start {
                        preempt_and_start_p81_stream(
                            &mut sockets,
                            &tcp81_handles,
                            p81_states,
                            &mut p81,
                            p81_hdr_buf,
                            &mut p81_pinned_slot,
                            frame_src,
                            runtime,
                            idx,
                            now_u64,
                        );
                        if p81.owner == Some(idx) && p81.tx_off > 0 {
                            p80.last_burst_turn = BurstTurn::Port81;
                        }
                        p80.p81_tx_busy = p81.owner == Some(idx)
                            && p81.tx_off < p81.tx_len
                            && sockets.get::<TcpSocket>(tcp81_handles[idx]).can_send();
                    }
                }
            }
            let p81_nested = FW_STATS.c0_net_cycles().wrapping_sub(p81_net0);
            let p81_excl = u64::from(ccount().wrapping_sub(p81_t0)).saturating_sub(p81_nested);
            FW_STATS.add_c0_p81_cycles(p81_excl.min(u64::from(u32::MAX)) as u32);
        }

        if superloop_tick_has_burst_budget(ccount().wrapping_sub(loop_t0)) {
            poll_net_burst(&mut iface, net_device, &mut sockets);
        }

        if is_periodic_log_due(
            false,
            now_u64,
            wifi.last_heartbeat_ms,
            PERIODIC_LOG_INTERVAL_MS,
        )
        .unwrap_or(false)
        {
            wifi.last_heartbeat_ms = now_u64;
            log_server_heartbeat(
                now_u64,
                net_device.is_connected(),
                p81.owner.is_some(),
                frame_src,
            );
        }

        let loop_delta = ccount().wrapping_sub(loop_t0);
        FW_STATS.update_max_loop_latency_us(loop_delta / 240);
    }
}

#[cfg(target_arch = "xtensa")]
#[inline(never)]
fn configure_xclk(
    ledc_periph: esp_hal::peripherals::LEDC<'static>,
    gpio21: esp_hal::peripherals::GPIO21<'static>,
) -> bool {
    use esp_hal::gpio::DriveMode;
    use esp_hal::ledc::channel::{self, ChannelIFace};
    use esp_hal::ledc::timer::{self, TimerIFace};
    use esp_hal::ledc::{LSGlobalClkSource, Ledc, LowSpeed};
    use esp_hal::time::Rate;
    static LEDC_CELL: static_cell::StaticCell<Ledc<'static>> = static_cell::StaticCell::new();
    static LSTIMER0_CELL: static_cell::StaticCell<timer::Timer<'static, LowSpeed>> =
        static_cell::StaticCell::new();
    static CHANNEL0_CELL: static_cell::StaticCell<channel::Channel<'static, LowSpeed>> =
        static_cell::StaticCell::new();

    let ledc = LEDC_CELL.init(Ledc::new(ledc_periph));
    ledc.set_global_slow_clock(LSGlobalClkSource::APBClk);
    let lstimer0 = LSTIMER0_CELL.init(ledc.timer::<LowSpeed>(timer::Number::Timer0));
    let xclk_timer_ok = lstimer0
        .configure(timer::config::Config {
            duty: timer::config::Duty::Duty1Bit,
            clock_source: timer::LSClockSource::APBClk,
            frequency: Rate::from_hz(klipper_cam_fw::config::DEFAULT_XCLK_FREQ_HZ),
        })
        .is_ok();
    let channel0 = CHANNEL0_CELL.init(ledc.channel(channel::Number::Channel0, gpio21));
    xclk_timer_ok
        && channel0
            .configure(channel::config::Config {
                timer: lstimer0,
                duty_pct: 50,
                drive_mode: DriveMode::PushPull,
            })
            .is_ok()
}

#[cfg(target_arch = "xtensa")]
#[allow(clippy::type_complexity)]
#[inline(never)]
fn configure_i2c0_and_ov2640(
    i2c0_periph: esp_hal::peripherals::I2C0<'static>,
    sda: esp_hal::peripherals::GPIO26<'static>,
    scl: esp_hal::peripherals::GPIO27<'static>,
) -> (
    bool,
    Option<Ov2640>,
    Option<
        klipper_cam_fw::EmbeddedHalSccb<
            esp_hal::i2c::master::I2c<'static, esp_hal::Blocking>,
            esp_hal::delay::Delay,
        >,
    >,
) {
    use esp_hal::delay::Delay;
    use esp_hal::i2c::master::{Config as I2cConfig, I2c};
    use esp_hal::time::Rate;
    use klipper_cam_fw::EmbeddedHalSccb;

    let i2c_cfg = I2cConfig::default().with_frequency(Rate::from_khz(200));
    match I2c::new(i2c0_periph, i2c_cfg) {
        Ok(i2c_bus) => {
            let i2c_bus = i2c_bus.with_sda(sda).with_scl(scl);
            let mut hw_sccb = EmbeddedHalSccb::new(i2c_bus, Delay::new());
            let (prog_ok, ov) = program_ov2640_over_sccb(&mut hw_sccb);
            (prog_ok, ov, Some(hw_sccb))
        }
        Err(_) => {
            write_kcam_line("[HW-2] I2C0 Master Init: FAIL");
            (false, None, None)
        }
    }
}

#[cfg(target_arch = "xtensa")]
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn configure_camera_inputs(
    p4: esp_hal::peripherals::GPIO4<'static>,
    p5: esp_hal::peripherals::GPIO5<'static>,
    p18: esp_hal::peripherals::GPIO18<'static>,
    p19: esp_hal::peripherals::GPIO19<'static>,
    p36: esp_hal::peripherals::GPIO36<'static>,
    p39: esp_hal::peripherals::GPIO39<'static>,
    p34: esp_hal::peripherals::GPIO34<'static>,
    p35: esp_hal::peripherals::GPIO35<'static>,
    p22: esp_hal::peripherals::GPIO22<'static>,
    p23: esp_hal::peripherals::GPIO23<'static>,
    p25: esp_hal::peripherals::GPIO25<'static>,
) {
    use esp_hal::gpio::{Input, InputConfig, Pull};
    static CAM_INPUTS_CELL: static_cell::StaticCell<[Input<'static>; 11]> =
        static_cell::StaticCell::new();
    let _ = CAM_INPUTS_CELL.init([
        Input::new(p4, InputConfig::default()),
        Input::new(p5, InputConfig::default()),
        Input::new(p18, InputConfig::default()),
        Input::new(p19, InputConfig::default()),
        Input::new(p36, InputConfig::default()),
        Input::new(p39, InputConfig::default()),
        Input::new(p34, InputConfig::default()),
        Input::new(p35, InputConfig::default()),
        Input::new(p22, InputConfig::default()),
        Input::new(p23, InputConfig::default()),
        Input::new(p25, InputConfig::default().with_pull(Pull::Up)),
    ]);
}

#[cfg(target_arch = "xtensa")]
struct Ov2640ControlApplier<'a, B>(&'a mut Ov2640, &'a mut B);

// DEVIATION R8-8: Xtensa-only Ov2640 control applier impl uses target_arch conditional compilation while host and Xtensa targets both run Clippy -D warnings. Approved by user on 2026-12-14.
#[cfg(target_arch = "xtensa")]
impl<'a, B: esp32_cam_sccb::SccbBus> klipper_cam_fw::http::CameraControlApplier
    for Ov2640ControlApplier<'a, B>
{
    fn apply_framesize(&mut self, val: FrameSize) -> Result<(), klipper_cam_fw::CameraError> {
        self.0.set_framesize(self.1, val)
    }

    fn apply_quality(&mut self, val: i32) -> Result<(), klipper_cam_fw::CameraError> {
        self.0.set_quality(self.1, val)
    }

    fn apply_brightness(&mut self, val: i32) -> Result<(), klipper_cam_fw::CameraError> {
        self.0.set_brightness(self.1, val)
    }

    fn apply_contrast(&mut self, val: i32) -> Result<(), klipper_cam_fw::CameraError> {
        self.0.set_contrast(self.1, val)
    }

    fn apply_saturation(&mut self, val: i32) -> Result<(), klipper_cam_fw::CameraError> {
        self.0.set_saturation(self.1, val)
    }

    fn apply_special_effect(&mut self, val: i32) -> Result<(), klipper_cam_fw::CameraError> {
        self.0.set_special_effect(self.1, val)
    }

    fn apply_hmirror(&mut self, val: bool) -> Result<(), klipper_cam_fw::CameraError> {
        self.0.set_hmirror(self.1, val)
    }

    fn apply_vflip(&mut self, val: bool) -> Result<(), klipper_cam_fw::CameraError> {
        self.0.set_vflip(self.1, val)
    }

    fn apply_awb(&mut self, val: bool) -> Result<(), klipper_cam_fw::CameraError> {
        self.0.set_whitebal(self.1, val)
    }

    fn apply_agc(&mut self, val: bool) -> Result<(), klipper_cam_fw::CameraError> {
        self.0.set_gain_ctrl(self.1, val)
    }

    fn apply_aec(&mut self, val: bool) -> Result<(), klipper_cam_fw::CameraError> {
        self.0.set_exposure_ctrl(self.1, val)
    }

    fn apply_ae_level(&mut self, val: i32) -> Result<(), klipper_cam_fw::CameraError> {
        self.0.set_ae_level(self.1, val)
    }

    fn apply_aec_value(&mut self, val: i32) -> Result<(), klipper_cam_fw::CameraError> {
        self.0.set_aec_value(self.1, val)
    }

    fn apply_agc_gain(&mut self, val: i32) -> Result<(), klipper_cam_fw::CameraError> {
        self.0.set_agc_gain(self.1, val)
    }

    fn apply_wb_mode(&mut self, val: i32) -> Result<(), klipper_cam_fw::CameraError> {
        self.0.set_wb_mode(self.1, val)
    }
}

/// Bare-metal Xtensa firmware entrypoint for `ESP32-WROVER-DEV`.
// DEVIATION R4-2, R8-2, R8-8, R9-1: Legacy Xtensa hardware entrypoint exceeds 60 lines and retains esp_hal::main and Wi-Fi/Flash startup unsafe blocks under S-4. Approved by user on 2026-12-14.
#[cfg(target_arch = "xtensa")]
#[esp_hal::main]
fn main() -> ! {
    use esp_hal::clock::CpuClock;
    use esp_hal::delay::Delay;
    use esp_hal::psram::{Psram, PsramCacheSpeed, PsramConfig, PsramSize};

    // 0. Exact ESP-IDF v5.5.4 + klipper_cam.c Startup Sequence:
    //    1) Read reset_reason, hold GPIO 16 (PSRAM CS#) HIGH from IRAM,
    //       initialize clocks (240 MHz), and immediately re-arm the 15s RTC_WDT.
    //    2) Power down/isolate the Wi-Fi/RF domain during early peripheral init
    //       (matching esp_rtc_init()).
    //    3) Never drive GPIO 4 as an output on ESP32-WROVER-DEV (`GPIO 4` is
    //       `CAM_PIN_D0` / `OV2640` `Y2`).
    //    4) Record boot breadcrumb in RTC_CNTL_STORE6/7_REG and detect booted
    //       OTA slot from MMU with ZERO boot-time NOR flash operations.
    const RTC_CNTL_RESET_STATE_REG: *const u32 = 0x3FF4_8034 as *const u32;
    // JUSTIFICATION: Read RTC controller reset state register during cold boot.
    // SAFETY: RTC_CNTL_RESET_STATE_REG is a valid MMIO register address.
    let reset_reason = unsafe { core::ptr::read_volatile(RTC_CNTL_RESET_STATE_REG) };
    BOOT_RESET_REASON.store(reset_reason, Ordering::Relaxed);
    hold_psram_cs_high_safe();

    let config = esp_hal::Config::default().with_cpu_clock(CpuClock::_240MHz);
    let peripherals = esp_hal::init(config);
    arm_rtc_wdt_15s();
    // Keep UART0 at 115200 baud for 80 MHz APB regardless of bootloader clock fallback.
    // JUSTIFICATION: Direct UART0 clkdiv register write guarantees 115200 baud
    // telemetry immediately after clock setup before any console printing.
    // SAFETY:
    // 1. Preconditions: Runs during single-core init before console writes.
    // 2. Alignment: `UART0::regs()` returns the aligned MMIO register block.
    // 3. Provenance & Lifetime: Static ESP32 UART0 peripheral register space.
    // 4. Aliasing: Exclusive single-core access before interrupts/Core 1 start.
    // 5. Volatile Semantics: Register PAC methods emit volatile MMIO accesses.
    // 6. Panic Safety: Non-panicking arithmetic (`80_000_000 / 115_200 = 694 + 7/16`).
    unsafe {
        let uart0 = esp_hal::peripherals::UART0::regs();
        while uart0.status().read().txfifo_cnt().bits() > 0 {}
        uart0.clkdiv().write(|w| w.bits((7 << 20) | 694));
    }
    esp_rtc_wifi_force_pd(true);
    let delay = Delay::new();

    let bc_prev = record_boot_breadcrumb_rtc_init(reset_reason);
    let mmu_booted_slot = detect_booted_ota_manager_from_mmu();
    feed_rtc_wdt();

    // Initialize internal DRAM heap (~80 KB strictly internal alongside static
    // WIFI_DRIVER_SLOT)
    esp_alloc::heap_allocator!(#[link_section = ".dram2_uninit"] size: 64 * 1024);
    esp_alloc::heap_allocator!(size: 16 * 1024);

    // Initialize 4 MB external PSRAM at 40 MHz Flash / 40 MHz PSRAM
    // (matching a364a6a^:sdkconfig.defaults CONFIG_ESPTOOLPY_FLASHFREQ_40M=y
    // + CONFIG_SPIRAM_SPEED_40M=y) and send 0xF5 (QPI exit) + 0x35 (1-bit SPI
    // QPI enter) via hardware SPI1_CS1 (ensure_psram_qpi_mode_spi1) without
    // ever bit-banging SD0..SD3!
    // On cold power-on reset (`(reset_reason & 0x3F) == 1`), wait 50 ms while
    // GPIO 16 (PSRAM CS#) is held HIGH so VDD_SDIO and the PSRAM chip's internal
    // POR stabilize cleanly at 240 MHz before Psram::new().
    if (reset_reason & 0x3F) == 1 {
        delay.delay_millis(50);
        feed_rtc_wdt();
    }
    let psram = Psram::new(
        peripherals.PSRAM,
        PsramConfig {
            size: PsramSize::Size(4 * 1024 * 1024),
            cache_speed: PsramCacheSpeed::PsramCacheF40mS40m,
            psram_vaddr_mode: FW_PSRAM_VADDR_MODE,
        },
    );
    if !ensure_psram_qpi_mode_spi1() {
        write_kcam_line("[PSRAM] Initial QPI transition timed out; will verify");
    }
    enable_app_cache_for_shared_psram();
    feed_rtc_wdt();

    let (psram_ptr, psram_len) = psram.raw_parts();

    // 1. Configure physical 24 MHz XCLK on GPIO 21 and I2C0/OV2640 unless
    //    compiled in `ota-only` recovery mode.
    let (xclk_hw_ok, ov2640_hw_ok, live_ov2640, kept_sccb) = if !OTA_ONLY_MODE {
        let xclk_ok = configure_xclk(peripherals.LEDC, peripherals.GPIO21);
        print_kcam_args(format_args!(
            "[HW-1] LEDC 24 MHz XCLK on GPIO 21: {}",
            if xclk_ok { "PASS" } else { "FAIL" }
        ));
        delay.delay_millis(25);
        feed_rtc_wdt();

        // 2. Configure physical I2C0 on GPIO 26 (SDA) / GPIO 27 (SCL) at 200 kHz
        //    and program OV2640
        let (ov_ok, ov, sccb) =
            configure_i2c0_and_ov2640(peripherals.I2C0, peripherals.GPIO26, peripherals.GPIO27);
        feed_rtc_wdt();
        (xclk_ok, ov_ok, ov, sccb)
    } else {
        write_kcam_line("[OTA-ONLY] Skipping XCLK, I2C0/OV2640, and camera GPIO init");
        (false, false, None, None)
    };

    // 3. Carve PSRAM buffers, run 7-crate HIL verification suite, and
    //    configure I2S0 camera (PSRAM carve only under `ota-only`).
    init_psram_and_run_hil(psram_ptr, psram_len, xclk_hw_ok);

    // 4. Configure physical camera input pads via esp-hal AFTER `set_pin`
    if !OTA_ONLY_MODE {
        configure_camera_inputs(
            peripherals.GPIO4,
            peripherals.GPIO5,
            peripherals.GPIO18,
            peripherals.GPIO19,
            peripherals.GPIO36,
            peripherals.GPIO39,
            peripherals.GPIO34,
            peripherals.GPIO35,
            peripherals.GPIO22,
            peripherals.GPIO23,
            peripherals.GPIO25,
        );
        delay.delay_millis(80);
    }

    // 5. Capture initial 1280x720 JPEG frame and initialize FirmwareRuntime
    let ov2640_dma_ok = capture_boot_dma_and_init_runtime(ov2640_hw_ok, bc_prev);
    // 6. Release Wi-Fi/RF force power-down, initialize calibrated PHY session,
    //    and bring up pure-Rust Wi-Fi STA MAC driver in static internal DRAM.
    esp_rtc_wifi_force_pd(false);
    delay.delay_millis(2);
    let phy_session = XtensaPhySession::new();
    core::mem::forget(phy_session);
    feed_rtc_wdt();

    let Some(dma_bufs) = WIFI_DMA_SLOT.take_and_init() else {
        write_kcam_line("[WIFI-ERR] WIFI_DMA_SLOT already taken");
        delay.delay_millis(20);
        quiesce_psram_and_software_reset();
    };
    let Some(wifi_driver_mem) = WIFI_DRIVER_PSRAM_SLOT.take() else {
        write_kcam_line("[WIFI-ERR] WIFI_DRIVER_PSRAM_SLOT missing");
        delay.delay_millis(20);
        quiesce_psram_and_software_reset();
    };
    let Some(wifi_driver_slot) = align_psram_wifi_driver_slot(wifi_driver_mem) else {
        write_kcam_line("[WIFI-ERR] PSRAM Wi-Fi driver alignment failed");
        delay.delay_millis(20);
        quiesce_psram_and_software_reset();
    };
    // DEVIATION R9-1: Construct singleton hardware Wi-Fi MMIO bus once during Core 0 startup. Approved by user on 2026-12-13.
    // JUSTIFICATION: Single-shot construction of the zero-sized Wi-Fi MMIO bus
    // handle for the sole `Esp32StaWifiDriver` instance.
    // SAFETY:
    // 1. Preconditions: `HardwareWifiMmioBus::take()` is never called here.
    // 2. Alignment: Zero-sized handle requires alignment 1.
    // 3. Provenance & Lifetime: Targets static ESP32 Wi-Fi MMIO space.
    // 4. Aliasing: Sole driver instance owns the bus for `'static`.
    // 5. Synchronization: Executes once on Core 0 before Core 1/IRQs start.
    // 6. Panic Safety: Bare-metal firmware builds with `panic = "abort"`.
    let wifi_bus = unsafe { HardwareWifiMmioBus::new() };
    let wifi_driver =
        FwWifiDriver::init_in_place_with_static_dma(wifi_driver_slot, wifi_bus, dma_bufs);
    feed_rtc_wdt();
    // JUSTIFICATION: Initialize the permanently pinned PSRAM `Esp32StaWifiDriver`
    // backed by static internal-DRAM `WIFI_DMA_SLOT` (`M-014`, `M-072`) after
    // calibrated PHY session bring-up.
    // SAFETY:
    // 1. Preconditions: `XtensaPhySession::new()` ran above and was forgotten
    //    to keep PHY calibrated and active for `'static`.
    // 2. Alignment & Layout: `dma_bufs` are 4-byte aligned in static internal
    //    DRAM `.bss` (`0x3FFA_E000..=0x3FFF_FFFF`); `wifi_driver` is aligned in PSRAM.
    // 3. Provenance & Lifetime: Both `'static mut` slices live forever and never
    //    move or drop after DMA ring arming.
    // 4. Aliasing: Single-shot slot takes grant sole `&mut` ownership.
    // 5. Synchronization: Runs on Core 0 before Core 1 or interrupts use Wi-Fi.
    // 6. Panic Safety: Bare-metal firmware builds with `panic = "abort"`.
    let sta_mac = match unsafe { wifi_driver.init(None) } {
        Ok(sta_mac) => sta_mac,
        Err(err) => {
            print_kcam_args(format_args!("[WIFI-ERR] wifi_driver.init failed: {err:?}"));
            delay.delay_millis(20);
            quiesce_psram_and_software_reset();
        }
    };
    feed_rtc_wdt();
    // JUSTIFICATION: Enable certified Core 0 `Interrupt::WIFI_MAC` RX drain into
    // `WIFI_ISR_RAW_RX_QUEUE<12>` so RX frames are harvested during TX bursts.
    // SAFETY:
    // 1. Preconditions: `wifi_driver.init` succeeded on Core 0 before Core 1.
    // 2. Alignment: `WIFI_DMA_SLOT` and `WIFI_ISR_RAW_RX_QUEUE` are aligned.
    // 3. Provenance & Lifetime: `wifi_driver` is pinned in PSRAM for `'static`.
    // 4. Aliasing: All 8 Core 0 poll sites route through `poll_net_device`
    //    (`poll_with_isr_rx` when owned) and all 3 scan sites pass
    //    `WIFI_ISR_RAW_RX_QUEUE` via `*_with_isr_rx` when owned, avoiding
    //    task-context `pop_received()`.
    // 5. Synchronization: `install` disables `WIFI_MAC` and uses `rsil 15`.
    // 6. Panic Safety: Bare-metal firmware builds with `panic = "abort"`.
    match unsafe { wifi_mac_isr_opt_in::install(wifi_driver) } {
        Ok(()) => write_kcam_line("[WIFI-ISR] Interrupt::WIFI_MAC installed (Priority1)"),
        Err(e) => print_kcam_args(format_args!("[WIFI-ISR] install skipped: {e}")),
    }
    if let Some(ampdu_pool) = WIFI_AMPDU_CHAIN_POOL.take() {
        match wifi_driver.try_set_ampdu_chain(ampdu_pool) {
            Ok(()) => {
                wifi_driver.set_ampdu_tuning(8, 0);
                wifi_driver.set_ampdu_tx_enabled(true);
                if !esp32_cam_wifi_mac::AMPDU_TX_HW_CERTIFIED {
                    write_kcam_line(
                        "[AMPDU] WARNING: AMPDU_TX_HW_CERTIFIED=false (uncertified-soak field trial active)",
                    );
                }
                print_kcam_args(format_args!(
                    "[AMPDU] chain pool<8> installed (max=8, delims=0, certified={})",
                    esp32_cam_wifi_mac::AMPDU_TX_HW_CERTIFIED
                ));
            }
            Err(err) => {
                print_kcam_args(format_args!(
                    "[AMPDU] WARNING: try_set_ampdu_chain failed: {err:?}; A-MPDU TX disabled"
                ));
            }
        }
    } else {
        write_kcam_line("[AMPDU] WARNING: WIFI_AMPDU_CHAIN_POOL already taken; A-MPDU TX disabled");
    }
    feed_rtc_wdt();
    // JUSTIFICATION: Wrap FlashStorage with multicore_ignore; Core1PauseGuard
    // parks APP_CPU in IRAM before every flash cache disable.
    // SAFETY:
    // 1. Preconditions: Runs after wifi_driver.init before APP_CPU starts.
    // 2. Alignment: FlashStorage takes ownership of peripheral singleton.
    // 3. Provenance & Lifetime: `peripherals.FLASH` has `'static` lifetime.
    // 4. Aliasing: Exclusively owned by `EspFlashAdapter` on Core 0.
    // 5. Synchronization: `Core1PauseGuard` parks Core 1 on all flash ops.
    // 6. Unwind safety: Bare-metal firmware builds with `panic = "abort"`.
    let mut flash_adapter = EspFlashAdapter(unsafe {
        esp_storage::FlashStorage::new(peripherals.FLASH).multicore_ignore()
    });
    load_boot_otadata_and_sha256(&mut flash_adapter, mmu_booted_slot);
    feed_rtc_wdt();

    let mut fw_config = KlipperCamConfig::from_build_env();
    let mut loaded_camera_role = CameraRole::BalancedHd;
    let mut saved_camera_settings = None;
    match ProvStore::load(&mut flash_adapter) {
        Ok(Some(loaded)) => {
            loaded_camera_role = loaded.camera_role();
            saved_camera_settings = loaded.camera_settings();
            let prov_ref: &'static ProvisionedConfig = PROV_CONFIG_CELL.init(loaded);
            if let Err(err) = prov_ref.apply_to(&mut fw_config) {
                print_kcam_args(format_args!(
                    "[PROV] Stored flash config invalid ({:?}); ignoring",
                    err
                ));
            } else {
                print_kcam_args(format_args!(
                    "[PROV] Loaded flash config: ssid='{}' ip_mode={:?}",
                    fw_config.network.wifi_ssid,
                    fw_config.ip_mode()
                ));
            }
        }
        Ok(None) => {
            write_kcam_line("[PROV] No flash provisioning record found");
        }
        Err(err) => {
            print_kcam_args(format_args!(
                concat!(
                    "[PROV] Flash provisioning load error ({:?}); ",
                    "using build defaults"
                ),
                err
            ));
        }
    }
    // Missing runtime slot is unreachable after boot init and has the same no-op continuation.
    let _ = FIRMWARE_RUNTIME.with_mut(|rt| {
        rt.config = fw_config;
        rt.server.config = fw_config;
        rt.server.set_device_mac(sta_mac);
        if !OTA_ONLY_MODE {
            rt.server.apply_saved_camera_role_and_settings(
                loaded_camera_role,
                saved_camera_settings.as_ref(),
            );
        }
    });
    feed_rtc_wdt();

    if should_enter_setup_on_boot(
        cfg!(feature = "provisioning-ap"),
        fw_config.has_sta_credentials(),
    ) {
        write_kcam_line("[SETUP] No valid Wi-Fi STA credentials; entering SoftAP Setup Mode");
        run_provisioning_ap_loop(wifi_driver, sta_mac, "", false, flash_adapter);
    }

    let (ssid, pass) = validate_wifi_station_config(&fw_config);
    feed_rtc_wdt();
    run_post_wifi_server_loop(
        wifi_driver,
        sta_mac,
        ssid,
        pass,
        flash_adapter,
        kept_sccb,
        live_ov2640,
        ov2640_dma_ok,
        peripherals.CPU_CTRL,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_main_firmware_self_test() {
        assert!(run_firmware_self_test());
    }

    #[test]
    fn test_core1_pause_state_nesting_epochs_and_timeout_rollback() {
        let st = Core1PauseState::new();
        assert!(!st.is_pause_requested());
        assert!(!st.is_faulted());

        // Timeout on 0 -> 1 must roll back depth so Core 1 is never stranded.
        assert!(!st.begin_pause(true, 4, || {}));
        assert!(!st.is_pause_requested());
        assert_eq!(st.req_epoch(), 1);
        assert_eq!(st.ack_epoch(), 0);

        // Simulate Core 1 acknowledging epoch 2 on the next pause request.
        st.ack_paused(2);
        // Wait: stale ACK from earlier cycle must be rejected and latch fault.
        assert!(!st.begin_pause(true, 4, || {}));
        assert!(st.is_faulted());
        assert!(!st.is_pause_requested());

        // Fresh state: test clean nested pause (0 -> 1 -> 2 -> 1 -> 0).
        let st2 = Core1PauseState::new();
        // Inactive Core 1 allows nesting without spinning.
        assert!(st2.begin_pause(false, 4, || {}));
        assert!(st2.begin_pause(false, 4, || {}));
        assert!(st2.is_pause_requested());
        assert!(st2.end_pause(false, 4, || {}));
        assert!(st2.is_pause_requested());
        assert!(st2.end_pause(false, 4, || {}));
        assert!(!st2.is_pause_requested());

        // Resume timeout when Core 1 stays parked latches fault and refuses
        // subsequent flash operations (preventing ABA race).
        let st3 = Core1PauseState::new();
        // Pre-seed depth=1, req=1, ack=1 as if Core 1 parked on epoch 1.
        assert!(st3.begin_pause(false, 1, || {}));
        st3.req_epoch.store(1, Ordering::Release);
        st3.ack_paused(1);
        // Nested pause while parked succeeds immediately without bumping epoch.
        assert!(st3.begin_pause(true, 1, || {}));
        // Inner resume decrements 2 -> 1 without unparking.
        assert!(st3.end_pause(true, 1, || {}));
        assert!(st3.is_pause_requested());
        // Outer resume 1 -> 0 times out because Core 1 did not clear ack_epoch.
        assert!(!st3.end_pause(true, 4, || {}));
        assert!(st3.is_faulted());
        assert!(!st3.begin_pause(true, 4, || {}));

        // M-019: On pause cycle >= 2, `req_epoch` MUST be bumped BEFORE
        // `depth` transitions `0 -> 1` so Core 1 observing `is_pause_requested()`
        // immediately reads the new epoch (never the stale previous epoch).
        let st4 = Core1PauseState::new();
        // Cycle 1: acknowledge epoch 1 inside feed_wdt callback (which runs only
        // after `depth: 0 -> 1` is published).
        assert!(st4.begin_pause(true, 16, || {
            assert!(st4.is_pause_requested());
            assert_eq!(st4.req_epoch(), 1);
            st4.ack_paused(st4.req_epoch());
        }));
        assert!(st4.end_pause(true, 16, || {
            assert!(!st4.is_pause_requested());
            st4.clear_ack();
        }));
        assert!(!st4.is_faulted());
        // Cycle 2: as soon as Core 1 observes `is_pause_requested() == true`,
        // `req_epoch()` MUST already be 2 (not stale 1).
        assert!(st4.begin_pause(true, 16, || {
            assert!(st4.is_pause_requested());
            assert_eq!(st4.req_epoch(), 2);
            st4.ack_paused(st4.req_epoch());
        }));
        assert!(!st4.is_faulted());
        assert!(st4.end_pause(true, 16, || {
            st4.clear_ack();
        }));
    }

    #[test]
    fn test_p80_wall_clock_caps_prevent_slowloris_lockout() {
        // Sliding idle deadline pushed forward, but wall-clock cap triggers.
        assert!(!p80_tx_deadline_exceeded(14_999, 1_000, 18_000));
        assert!(p80_tx_deadline_exceeded(16_000, 1_000, 20_000));
        // Idle deadline triggers when no progress is made.
        assert!(p80_tx_deadline_exceeded(5_000, 1_000, 5_000));

        // OTA RX slow-drip hits 120s wall-clock cap despite fresh rx bytes.
        assert!(!p80_ota_rx_expired(120_999, 120_900, 1_000));
        assert!(p80_ota_rx_expired(121_000, 120_950, 1_000));
        // OTA RX idle timeout triggers after 30s without bytes.
        assert!(p80_ota_rx_expired(32_001, 2_000, 1_000));
    }

    #[test]
    fn test_logic004_r1_ota_headers_exceed_headroom_prevents_livelock() {
        // Exact boundary on 4096 B header buffer: 4072 B headers leave 24 B headroom.
        assert!(!ota_headers_exceed_headroom(4072, 4096));
        // 4073..=4096 B headers leave <= 23 B (< ESP_IMAGE_HEADER_LEN) -> reject with 431.
        assert!(ota_headers_exceed_headroom(4073, 4096));
        assert!(ota_headers_exceed_headroom(4096, 4096));
        assert!(ota_headers_exceed_headroom(usize::MAX, 4096));
    }

    #[test]
    fn test_decode_ota_slot_from_mmu_entries_bounds() {
        // Invalid bit 0x100 on both entries returns None (no silent Ota0).
        assert_eq!(decode_ota_slot_from_mmu_entries(0x100, 0x100), None);
        // Out-of-partition page returns None.
        assert_eq!(decode_ota_slot_from_mmu_entries(0x00, 0xFF), None);
        // Valid ota_0 page (0x20000 >> 16 = 0x02).
        assert_eq!(
            decode_ota_slot_from_mmu_entries(0x02, 0x100),
            Some(OtaSlot::Ota0)
        );
        // Valid ota_1 page (0x1D0000 >> 16 = 0x1D).
        assert_eq!(
            decode_ota_slot_from_mmu_entries(0x100, 0x1D),
            Some(OtaSlot::Ota1)
        );
    }

    #[test]
    fn test_should_enter_setup_on_boot_decision_matrix() {
        assert!(should_enter_setup_on_boot(true, false));
        assert!(!should_enter_setup_on_boot(true, true));
        assert!(!should_enter_setup_on_boot(false, false));
        assert!(!should_enter_setup_on_boot(false, true));
    }

    #[test]
    fn test_should_retry_sta_after_ap_idle_threshold_and_guards() {
        // Unprovisioned board (`had_saved_creds == false`) stays in SoftAP.
        assert!(!should_retry_sta_after_ap_idle(false, 0, 500_000, 0));
        // Active client prevents idle fallback reboot.
        assert!(!should_retry_sta_after_ap_idle(true, 1, 500_000, 0));
        // Just below the 180_000 ms threshold does not trigger.
        assert!(!should_retry_sta_after_ap_idle(
            true,
            0,
            10_000 + AP_FALLBACK_IDLE_RETRY_MS - 1,
            10_000
        ));
        // Exactly at and beyond 180_000 ms triggers STA retry reboot.
        assert!(should_retry_sta_after_ap_idle(
            true,
            0,
            10_000 + AP_FALLBACK_IDLE_RETRY_MS,
            10_000
        ));
        assert!(should_retry_sta_after_ap_idle(true, 0, 1_000_000, 10_000));
        // Clock skew / saturating_sub guard never underflows.
        assert!(!should_retry_sta_after_ap_idle(true, 0, 5_000, 10_000));
    }

    #[test]
    fn test_setup_l2_udp_intercept_dhcp_dns_and_passthrough() {
        let ap_mac = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
        let client_mac = [0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33];
        let mut dhcp = DhcpServer::new();
        let mut rx_frame = [0u8; 512];
        let mut tx_frame = [0u8; 512];

        // 1. DHCPDISCOVER -> DHCPOFFER broadcast Ethernet/IPv4/UDP reply.
        let mut dhcp_req = [0u8; 244];
        dhcp_req[0] = 1; // BOOTREQUEST
        dhcp_req[1] = 1; // Ethernet
        dhcp_req[2] = 6; // MAC len
        dhcp_req[4..8].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
        dhcp_req[28..34].copy_from_slice(&client_mac);
        dhcp_req[236..240].copy_from_slice(&[99, 130, 83, 99]); // Magic cookie
        dhcp_req[240..244].copy_from_slice(&[53, 1, 1, 255]); // DHCPDISCOVER + END
        rx_frame[42..42 + dhcp_req.len()].copy_from_slice(&dhcp_req);
        let req_len = finalize_udp_eth_reply(
            &mut rx_frame,
            [0xFF; 6],
            client_mac,
            [0, 0, 0, 0],
            [255, 255, 255, 255],
            DHCP_CLIENT_PORT,
            DHCP_SERVER_PORT,
            dhcp_req.len(),
            1,
        )
        .expect("build DHCPDISCOVER frame");
        match process_setup_l2_udp_frame(
            &rx_frame[..req_len],
            ap_mac,
            AP_IP,
            &mut dhcp,
            2,
            &mut tx_frame,
        ) {
            SetupL2UdpAction::Reply(n) => {
                assert!(n >= 42 + 240);
                assert_eq!(&tx_frame[0..6], &[0xFF; 6]);
                assert_eq!(&tx_frame[6..12], &ap_mac);
                assert_eq!(&tx_frame[26..30], &AP_IP);
                assert_eq!(&tx_frame[30..34], &[255, 255, 255, 255]);
                assert_eq!(
                    u16::from_be_bytes([tx_frame[34], tx_frame[35]]),
                    DHCP_SERVER_PORT
                );
                assert_eq!(
                    u16::from_be_bytes([tx_frame[36], tx_frame[37]]),
                    DHCP_CLIENT_PORT
                );
                // IPv4 header checksum validates to 0.
                assert_eq!(
                    internet_checksum_fold(internet_checksum_add_slice(0, &tx_frame[14..34])),
                    0
                );
            }
            other => panic!("expected DHCP Reply, got {:?}", other),
        }

        // 2. DNS A query -> unicast Ethernet/IPv4/UDP answer pointing to 192.168.4.1.
        let dns_query: [u8; 29] = [
            0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'c',
            b'a', b'p', b't', b'i', b'v', b'e', 0x03, b'l', b'a', b'n', 0x00, 0x00, 0x01, 0x00,
            0x01,
        ];
        rx_frame[42..42 + dns_query.len()].copy_from_slice(&dns_query);
        let dns_req_len = finalize_udp_eth_reply(
            &mut rx_frame,
            ap_mac,
            client_mac,
            [192, 168, 4, 2],
            AP_IP,
            54321,
            DNS_PORT,
            dns_query.len(),
            3,
        )
        .expect("build DNS query frame");
        match process_setup_l2_udp_frame(
            &rx_frame[..dns_req_len],
            ap_mac,
            AP_IP,
            &mut dhcp,
            4,
            &mut tx_frame,
        ) {
            SetupL2UdpAction::Reply(n) => {
                assert!(n >= 42 + dns_query.len() + 16);
                assert_eq!(&tx_frame[0..6], &client_mac);
                assert_eq!(&tx_frame[26..30], &AP_IP);
                assert_eq!(&tx_frame[30..34], &[192, 168, 4, 2]);
                assert_eq!(u16::from_be_bytes([tx_frame[34], tx_frame[35]]), DNS_PORT);
                assert_eq!(u16::from_be_bytes([tx_frame[36], tx_frame[37]]), 54321);
                assert_eq!(&tx_frame[n - 4..n], &AP_IP);
            }
            other => panic!("expected DNS Reply, got {:?}", other),
        }

        // 3. Non-DHCP/DNS UDP port (e.g. port 80) passes straight to smoltcp.
        let tcp_or_other_len = finalize_udp_eth_reply(
            &mut rx_frame,
            ap_mac,
            client_mac,
            [192, 168, 4, 2],
            AP_IP,
            50000,
            80,
            4,
            5,
        )
        .expect("build non-setup UDP frame");
        assert_eq!(
            process_setup_l2_udp_frame(
                &rx_frame[..tcp_or_other_len],
                ap_mac,
                AP_IP,
                &mut dhcp,
                6,
                &mut tx_frame,
            ),
            SetupL2UdpAction::PassToStack
        );
    }

    #[test]
    fn test_setup_l2_udp_dhcpnak_broadcasts_when_src_ip_nonzero_and_bcast_flag_clear() {
        let ap_mac = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
        let client_mac = [0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33];
        let wrong_subnet_ip = [172, 22, 1, 52];
        let mut dhcp = DhcpServer::new();
        let mut rx_frame = [0u8; 512];
        let mut tx_frame = [0u8; 512];

        // DHCPREQUEST from wrong subnet (172.22.1.52) with BOOTP broadcast flag B = 0.
        let mut dhcp_req = [0u8; 250];
        dhcp_req[0] = 1; // BOOTREQUEST
        dhcp_req[1] = 1; // Ethernet
        dhcp_req[2] = 6; // MAC len
        dhcp_req[4..8].copy_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
        dhcp_req[10..12].copy_from_slice(&[0x00, 0x00]); // B = 0
        dhcp_req[12..16].copy_from_slice(&wrong_subnet_ip); // ciaddr = 172.22.1.52
        dhcp_req[28..34].copy_from_slice(&client_mac);
        dhcp_req[236..240].copy_from_slice(&[99, 130, 83, 99]); // Magic cookie
        dhcp_req[240..243].copy_from_slice(&[53, 1, 3]); // DHCPREQUEST
        dhcp_req[243..249].copy_from_slice(&[50, 4, 172, 22, 1, 52]); // Requested IP
        dhcp_req[249] = 255; // END
        rx_frame[42..42 + dhcp_req.len()].copy_from_slice(&dhcp_req);

        let req_len = finalize_udp_eth_reply(
            &mut rx_frame,
            ap_mac,
            client_mac,
            wrong_subnet_ip,
            [255, 255, 255, 255],
            DHCP_CLIENT_PORT,
            DHCP_SERVER_PORT,
            dhcp_req.len(),
            1,
        )
        .expect("build wrong-subnet DHCPREQUEST frame");

        match process_setup_l2_udp_frame(
            &rx_frame[..req_len],
            ap_mac,
            AP_IP,
            &mut dhcp,
            2,
            &mut tx_frame,
        ) {
            SetupL2UdpAction::Reply(n) => {
                assert!(n >= 42 + 240);
                assert_eq!(&tx_frame[0..6], &[0xFF; 6]);
                assert_eq!(&tx_frame[6..12], &ap_mac);
                assert_eq!(&tx_frame[26..30], &AP_IP);
                assert_eq!(&tx_frame[30..34], &[255, 255, 255, 255]);
                assert_eq!(
                    u16::from_be_bytes([tx_frame[34], tx_frame[35]]),
                    DHCP_SERVER_PORT
                );
                assert_eq!(
                    u16::from_be_bytes([tx_frame[36], tx_frame[37]]),
                    DHCP_CLIENT_PORT
                );
                assert_eq!(tx_frame[42], 2); // BOOTREPLY
                assert_ne!(tx_frame[42 + 10] & 0x80, 0); // DHCPNAK sets B = 1
                assert!(tx_frame[42 + 240..n].windows(3).any(|w| w == [53, 1, 6]));
                assert_eq!(
                    internet_checksum_fold(internet_checksum_add_slice(0, &tx_frame[14..34])),
                    0
                );
            }
            other => panic!("expected DHCPNAK Reply, got {:?}", other),
        }
    }

    #[test]
    fn test_boot_role_and_saved_settings_restoration_matrix() {
        use esp32_cam_hal::SavedCameraSettings;
        use esp32_cam_types::CameraStatus;

        let mut rt = FirmwareRuntime::new_default();
        rt.server
            .apply_saved_camera_role_and_settings(CameraRole::HighFpsStream, None);
        assert_eq!(rt.server.control_state.role, CameraRole::HighFpsStream);
        assert_eq!(rt.server.control_state.framesize, FrameSize::Vga);
        assert_eq!(rt.server.control_state.quality, 14);

        let custom = SavedCameraSettings {
            status: CameraStatus {
                framesize: FrameSize::Uxga,
                quality: 2,
                aec: false,
                aec_value: 510,
                agc: false,
                agc_gain: 0,
                awb: false,
                wb_mode: 3,
                ..CameraStatus::default()
            },
            pixformat: PixelFormat::Jpeg,
        };
        rt.server
            .apply_saved_camera_role_and_settings(CameraRole::TimelapseStill, Some(&custom));
        assert_eq!(rt.server.control_state.role, CameraRole::TimelapseStill);
        assert_eq!(rt.server.control_state.framesize, FrameSize::Uxga);
        assert_eq!(rt.server.control_state.quality, 2);
        assert!(!rt.server.control_state.aec);
        assert_eq!(rt.server.control_state.aec_value, 510);
        assert_eq!(rt.server.control_state.wb_mode, 3);
    }

    #[test]
    fn test_psram_4x384k_pool_budget_leaves_over_1_2_mib_free_in_4_mib() {
        assert_eq!(PSRAM_JPEG_POOL_SLOTS, 4);
        assert_eq!(PSRAM_JPEG_SLOT_BYTES, 384 * 1024);
        assert_eq!(PSRAM_JPEG_POOL_SLOTS * PSRAM_JPEG_SLOT_BYTES, 1_536 * 1024);
        assert_eq!(REQUIRED_PSRAM_BYTES, 2_616 * 1024);
        let total_wrover_psram = 4 * 1024 * 1024;
        let wifi_driver_budget = 269_112;
        let low_used = PSRAM_CARVED_TCP_BUFFERS_BYTES + wifi_driver_budget;
        let high_used = PSRAM_JPEG_POOL_SLOTS * PSRAM_JPEG_SLOT_BYTES;
        assert!(low_used < PSRAM_LOW_HIGH_SPLIT_BYTES);
        assert!(high_used < PSRAM_LOW_HIGH_SPLIT_BYTES);
        assert_eq!(total_wrover_psram, 2 * PSRAM_LOW_HIGH_SPLIT_BYTES);
        let free_low = PSRAM_LOW_HIGH_SPLIT_BYTES - low_used;
        let free_high = PSRAM_LOW_HIGH_SPLIT_BYTES - high_used;
        assert_eq!(free_low + free_high, 1_283_272);
    }

    #[test]
    fn test_p80_fresh_snap_wait_blocks_half_close_reap_and_triggers_single_core_capture() {
        let wait =
            FreshSnapshotWait::arm(7, ControlSyncState::Clean, 1_000).expect("valid fresh wait");
        let idle = P80IdleReapState {
            aborted_early: false,
            ota_streaming: false,
            tx_len: 0,
            closing: false,
            fresh_snap_wait: None,
        };
        assert!(idle.can_reap_idle_or_half_closed());

        let waiting = P80IdleReapState {
            fresh_snap_wait: Some(wait),
            ..idle
        };
        assert!(
            !waiting.can_reap_idle_or_half_closed(),
            "active FreshSnapshotWait must block CloseWait/idle reaper from aborting GET /snapshot"
        );

        let base_sched = SingleCoreCaptureSchedule {
            now_ms: 1_050,
            last_capture_ms: 1_000,
            post_snapshot_refresh_at_ms: None,
            any_fresh_snap_wait: false,
            p80_actively_sending: false,
            p81_stream_active: false,
        };
        assert!(!base_sched.is_capture_due());

        let fresh_sched = SingleCoreCaptureSchedule {
            any_fresh_snap_wait: true,
            ..base_sched
        };
        assert!(
            fresh_sched.is_capture_due(),
            "single-core fallback must capture immediately (>=15 ms spacing) when FreshSnapshotWait is armed"
        );
        assert!(
            !SingleCoreCaptureSchedule {
                now_ms: 1_010,
                ..fresh_sched
            }
            .is_capture_due(),
            "15 ms minimum inter-capture guard must still hold"
        );
    }
}
