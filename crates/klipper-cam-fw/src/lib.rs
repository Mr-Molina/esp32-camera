//! Bare-metal `#![no_std]` Klipper 3D Printer Camera & OTA firmware library.
//!
//! # Modules
//!
//! - [`addba_budget`]: Attempt budget for TX BlockAck (A-MPDU) negotiation.
//! - [`ap_select`]: Multi-pass AP selection and roam policy.
//! - [`captive_net`]: Pure-Rust SoftAP DHCPv4 server and captive-portal DNS.
//! - [`config`]: Hardware pinout, camera sensor, network, and security config.
//! - [`dhcp_retry`]: DHCP client retry policy.
//! - [`http`]: Non-blocking HTTP control and multipart MJPEG stream servers.
//! - [`ota`]: Flash partition layout, constant-time token check, and rollback.
//! - [`prov_store`]: Brownout-safe dual-sector flash provisioning store.
//! - [`prov_uart`]: Setup-Mode-only UART0 provisioning CLI fallback.
//! - [`runtime`]: Bare-metal multi-core execution and cooperative scheduling.
//! - [`server`]: Modular Port 80, Port 81, Wi-Fi/ARP, net-poll, and frame seams.
//! - [`spsc_ring`]: Lock-free SPSC ring buffer for inter-core JPEG transfer.
//! - [`telemetry`]: Performance counters, stream diagnostics, and telemetry.
//! - [`zero_copy_pool`]: Lock-free 4-slot atomic PSRAM zero-copy frame pool.

#![no_std]
#![deny(unsafe_code)]
#![cfg_attr(target_arch = "xtensa", feature(asm_experimental_arch))]

#[cfg(test)]
extern crate alloc;

pub mod addba_budget;
pub mod ap_select;
pub mod camera_role;
pub mod captive_net;
pub mod config;
pub mod dhcp_retry;
pub mod frame_buffer;
pub mod http;
pub mod ota;
#[allow(unsafe_code)]
pub mod prov_store;
#[allow(unsafe_code)]
pub mod prov_uart;
pub mod runtime;
pub mod server;
pub mod spsc_drain;
pub mod spsc_ring;
#[allow(unsafe_code)]
pub mod telemetry;
pub mod zero_copy_pool;

pub use addba_budget::{
    AddbaBudget, ADDBA_RETRY_MAX_MS, ADDBA_RETRY_MIN_MS, ADDBA_UNSENT_RETRY_MS,
};
pub use ap_select::{
    roam_decision, roam_scan_trigger, roam_tracker, smooth_rssi_ewma_x16, ApCandidate, ApTracker,
    LinkHealth, RoamBackoff, RoamDecision, RoamGate, RoamTrigger, TxRateSample, WeakLinkTimer,
    MAX_AP_CANDIDATES, MISSED_PASS_PENALTY_DB, ROAM_CHECK_INTERVAL_MS, ROAM_DEGRADED_HYSTERESIS_DB,
    ROAM_HYSTERESIS_DB, ROAM_MAX_SCAN_INTERVAL_MS, ROAM_MIN_RATE_SAMPLE_FRAMES,
    ROAM_MIN_SCAN_INTERVAL_MS, ROAM_RECOVERY_HYSTERESIS_DB, ROAM_RECOVERY_TX_RATE_MBPS_X2,
    ROAM_STREAM_GUARD_RSSI_DBM, ROAM_TRIGGER_RSSI_DBM, ROAM_TRIGGER_TX_RATE_MBPS_X2,
    ROAM_WEAK_DURATION_MS, SCAN_ACTIVE_MAX_MS, SCAN_ACTIVE_MIN_MS, SCAN_PASSES,
};

pub use camera_role::{
    validate_jpeg_quality, validate_manual_aec_value, validate_manual_agc_gain, validate_wb_mode,
    CameraRole, ControlSyncState, FreshSnapshotWait, MAX_JPEG_QUALITY, MAX_MANUAL_AEC_VALUE,
    MAX_MANUAL_AGC_GAIN, MAX_WB_MODE, MIN_JPEG_QUALITY, PSRAM_JPEG_POOL_SLOTS,
    PSRAM_JPEG_SLOT_BYTES, PSRAM_NON_FRAME_FIXED_BYTES, REQUIRED_PSRAM_BYTES,
    SNAPSHOT_FRESH_WAIT_MAX_MS,
};
pub use captive_net::{
    handle_captive_dns_query, DhcpServer, AP_IP, AP_SUBNET_MASK, CAPTIVE_PORTAL_URI,
    DHCP_CLIENT_PORT, DHCP_LEASE_SECS, DHCP_POOL_SIZE, DHCP_POOL_START_HOST, DHCP_SERVER_PORT,
    DNS_PORT, DNS_TTL_SECS,
};

pub use config::{
    active_ota_token, active_wifi_pass, active_wifi_ssid, BoardVariant, CameraPinout, ConfigError,
    IpMode, Ipv4Addr, KlipperCamConfig, NetworkConfig, NvsConfigOverrides, StaticIpConfig,
    TakePictureConfig, WifiAuthMode, AITHINKER_FLASH_LED_GPIO, AITHINKER_PINOUT,
    DEFAULT_CONTROL_PORT, DEFAULT_FB_COUNT, DEFAULT_JPEG_QUALITY, DEFAULT_OTA_TOKEN,
    DEFAULT_STREAM_PACING_MS, DEFAULT_STREAM_PORT, DEFAULT_WIFI_RECONNECT_MS, DEFAULT_XCLK_FREQ_HZ,
    ESP32S3_GOOUUU_PINOUT, ESP32S3_WROOM_PINOUT, ESP32S3_XIAO_PINOUT, HTTP_PORT, JPEG_QUALITY,
    MIN_OTA_TOKEN_LEN, OTA_TOKEN, STREAM_PORT, WROVER_KIT_PINOUT,
};
pub use esp32_cam_conversions::{
    self, decode_jpeg_to_rgb565, decode_jpeg_to_rgb888, encode_grayscale_to_jpeg,
    encode_rgb888_to_jpeg, encode_yuv422_to_jpeg, frame_to_bmp, parse_jpeg_dimensions,
    verify_jpeg_eoi, verify_jpeg_soi,
};
pub use esp32_cam_hal::{
    self, AiThinkerPins, BoardPins, CameraConfig as HalCameraConfig,
    CameraDriver as HalCameraDriver, Esp32S3GoouuuPins, Esp32S3WroomPins, Esp32S3XiaoPins,
    FrameGuard as HalFrameGuard, FramePool, HalCameraSensor, HalOv2640Sensor, Initialized,
    Streaming, Uninitialized, WroverKitPins,
};
pub use esp32_cam_ll::{
    self, calc_dma_sizes, DmaElement, DmaSizeConfig, Esp32I2sCamera, Esp32S2I2sCamera,
    Esp32S3LcdCam, XclkConfig, XclkController,
};
pub use esp32_cam_sccb::{self, EmbeddedHalSccb, MockSccbBus, SccbBus, SccbTransaction};
pub use esp32_cam_sensors::ov2640::Ov2640;
pub use esp32_cam_sensors::{self, CameraSensor};
pub use esp32_cam_types::{
    CameraError, CameraFbLocation, CameraGrabMode, CameraModel, CameraStatus, FrameSize,
    GainCeiling, GrabMode, PixelFormat, SensorId,
};
pub use frame_buffer::{PingPongFrameBuffer, TripleFrameBuffer};
pub use http::{
    apply_camera_control_diff, extract_http_status_code, format_control_json,
    format_mjpeg_part_header, format_ota_minimal_root, format_status_json, framesize_control_code,
    framesize_label, parse_framesize_val, parse_http_request, write_http_error,
    write_mjpeg_part_header, CameraControlApplier, CameraControlState, CameraDriver, FrameGuard,
    HttpError, HttpMethod, HttpRequest, HttpResponseView, KlipperCamServer, ServerPort,
    SliceWriter, StreamSessionGuard, TelemetrySnapshot, CONTROL_JSON_BUF_LEN,
    KLIPPER_CONTROL_PANEL_HTML, KLIPPER_ROOT_STATUS_PAGE, MJPEG_BOUNDARY, MJPEG_CONTENT_TYPE,
    STATUS_JSON_BUF_LEN, STREAM_DISABLED_503_BODY, SYNTHETIC_HD_JFIF_FRAME,
};
pub use ota::{
    crc32_ieee, find_partition_by_label, validate_ota_image_header, verify_ota_token,
    verify_partition_table_integrity, AlignedFlashChunk, AlignedOtaBuf, Core1ParkControl,
    Core1PauseGuard, EspImageHeader, GuardedFlashStorage, MockNorFlash, NoOpFlashStorage,
    OtaDataManager, OtaDataSector, OtaDataSelect, OtaError, OtaFlashStorage, OtaImgState, OtaSlot,
    OtaWriteSession, PartitionEntry, PartitionSubType, PartitionType, ESP_IMAGE_HEADER_LEN,
    ESP_IMAGE_HEADER_MAGIC, ESP_IMAGE_MAX_SEGMENTS, ESP_IMAGE_MIN_SEGMENTS, FLASH_SECTOR_SIZE,
    NVS_OFFSET, NVS_SIZE, OTADATA_OFFSET, OTADATA_SECTOR_0_OFFSET, OTADATA_SECTOR_1_OFFSET,
    OTADATA_SIZE, OTA_0_OFFSET, OTA_0_SIZE, OTA_1_OFFSET, OTA_1_SIZE, OTA_CHUNK_SIZE,
    OTA_PARTITION_MAX_SIZE, PARTITION_TABLE, PHY_INIT_OFFSET, PHY_INIT_SIZE,
};
pub use prov_store::{
    ProvStore, ProvStoreError, ProvisionedConfig, FLAG_PROVISIONED, FLAG_STATIC_IP,
    MAX_OTA_TOKEN_LEN, MAX_PASS_LEN, MAX_SSID_LEN, MAX_STATIC_PREFIX_LEN, MIN_STATIC_PREFIX_LEN,
    OFF_CAMERA_ROLE, PROV_MAGIC, PROV_RECORD_LEN, PROV_SECTOR_A_OFFSET, PROV_SECTOR_B_OFFSET,
    PROV_VERSION,
};
pub use prov_uart::{UartProvAction, UartProvSession, UartReply};
pub use runtime::{
    FirmwareRuntime, SensorHalAdapter, TakePictureRunner, WifiLifecycleState, WifiStaState,
};
pub use spsc_drain::{
    drain_pass_budget, ChunkIngestOutcome, SpscDrainError, SpscFrameAssembler,
    SPSC_IDLE_MAX_PASSES, SPSC_STREAM_HEAVY_PASSES, SPSC_STREAM_LIGHT_PASSES,
};
pub use spsc_ring::{
    Core1JpegSpsc, JpegSpscSlot, JPEG_SPSC_CHUNK_BYTES, SPSC_FLAG_ABORT, SPSC_FLAG_EOF,
    SPSC_FLAG_SOF,
};
pub use telemetry::{
    ccount, format_sha256_hex, measure_stack_hwm, measure_stack_hwm_volatile, paint_stack_sentinel,
    reset_reason_label, FwStats, FwStatsSnapshot, StackHwmCache, STACK_HWM_CACHE_MS,
};
pub use zero_copy_pool::{
    align_cache_span, AcquirePolicy, CoherentFenceCacheSync, FrameCacheSync, FramePoolError,
    FrameSlotPin, NoopFrameCacheSync, ParkMode, PoolParkGuard, PoolStats, SlotPhase,
    WriteSlotLease, ZeroCopyFramePool, DEFAULT_CACHE_LINE_BYTES, MAX_SLOT_PINS, POOL_SLOTS,
    SLOT_ALIGNMENT,
};
