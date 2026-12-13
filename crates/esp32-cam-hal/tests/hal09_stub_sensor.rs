//! HAL-09: the built-in `HalOv2640Sensor` is a stub, and must not report
//! success for configuration it never performs.

use esp32_cam_hal::{HalCameraSensor, HalOv2640Sensor};
use esp32_cam_sccb::{MockSccbBus, SccbTransaction};
use esp32_cam_types::{CameraError, CameraSccbAddr, FrameSize, GainCeiling, PixelFormat};

/// Every setter opened with the OV2640 bank-select prelude and then stopped,
/// recording the requested value and returning `Ok`. Only `set_quality` went
/// on to write a real register. So `set_framesize(Hd)` selected a bank, wrote
/// nothing else, reported success and recorded HD — while the sensor stayed
/// at whatever reset had left it. The single bank-select write is what made
/// it look functional.
#[test]
fn test_hal09_incomplete_setters_refuse_instead_of_claiming_success() {
    let mut bus: MockSccbBus<128> = MockSccbBus::new();
    let mut sensor = HalOv2640Sensor::new();
    let before = sensor.status().framesize;

    assert_eq!(
        HalCameraSensor::set_framesize(&mut sensor, &mut bus, FrameSize::Hd),
        Err(CameraError::NotSupported)
    );
    assert_eq!(
        HalCameraSensor::set_pixformat(&mut sensor, &mut bus, PixelFormat::Jpeg),
        Err(CameraError::NotSupported)
    );
    assert_eq!(
        HalCameraSensor::set_gainceiling(&mut sensor, &mut bus, GainCeiling::X16),
        Err(CameraError::NotSupported)
    );

    assert_eq!(
        sensor.status().framesize,
        before,
        "a refused framesize must not be recorded"
    );
    assert_eq!(
        bus.transaction_count(),
        0,
        "a refusing setter must not even select a bank"
    );
}

/// `set_quality` and `reset` are the parts that were finished; they keep
/// working, so the stub is still useful for what it actually implements.
#[test]
fn test_hal09_implemented_operations_still_work() {
    let mut bus: MockSccbBus<128> = MockSccbBus::new();
    let mut sensor = HalOv2640Sensor::new();

    assert_eq!(
        HalCameraSensor::set_quality(&mut sensor, &mut bus, 12),
        Ok(())
    );
    assert!(
        bus.transactions().iter().any(|tx| matches!(
            tx,
            SccbTransaction::Write8 { slv_addr, reg: 0x44, val: 12 }
                if *slv_addr == CameraSccbAddr::OV2640
        )),
        "set_quality must still write the QS register"
    );

    assert_eq!(HalCameraSensor::reset(&mut sensor, &mut bus), Ok(()));
}

struct FakeClock {
    now: u64,
    ticks: u32,
}

impl FakeClock {
    const fn new() -> Self {
        Self { now: 0, ticks: 0 }
    }
}

impl esp32_cam_hal::MonotonicClock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.now
    }

    fn delay_ms(&mut self, ms: u32) {
        self.now = self.now.saturating_add(u64::from(ms));
        self.ticks = self.ticks.saturating_add(1);
    }
}

struct BusyAfSensor {
    id: esp32_cam_types::SensorId,
    status: esp32_cam_types::CameraStatus,
}

impl BusyAfSensor {
    const fn new() -> Self {
        Self {
            id: esp32_cam_types::SensorId {
                midh: 0,
                midl: 0,
                pid: 0x5640,
                ver: 0,
            },
            status: esp32_cam_types::CameraStatus::new(),
        }
    }
}

#[cfg(not(feature = "sensors"))]
impl<B: esp32_cam_sccb::SccbBus> HalCameraSensor<B> for BusyAfSensor {
    fn model(&self) -> esp32_cam_types::CameraModel {
        esp32_cam_types::CameraModel::Ov5640
    }
    fn id(&self) -> &esp32_cam_types::SensorId {
        &self.id
    }
    fn status(&self) -> &esp32_cam_types::CameraStatus {
        &self.status
    }
    fn status_mut(&mut self) -> &mut esp32_cam_types::CameraStatus {
        &mut self.status
    }
    fn reset(&mut self, _bus: &mut B) -> Result<(), CameraError> {
        Ok(())
    }
    fn set_pixformat(&mut self, _bus: &mut B, _pf: PixelFormat) -> Result<(), CameraError> {
        Ok(())
    }
    fn set_framesize(&mut self, _bus: &mut B, fs: FrameSize) -> Result<(), CameraError> {
        self.status.framesize = fs;
        Ok(())
    }
}

#[cfg(not(feature = "sensors"))]
impl<B: esp32_cam_sccb::SccbBus> esp32_cam_hal::CameraAutofocus<B> for BusyAfSensor {
    fn af_is_supported(&self) -> bool {
        true
    }
    fn af_init(
        &mut self,
        _bus: &mut B,
        _config: &esp32_cam_hal::AfConfig,
    ) -> Result<(), CameraError> {
        Ok(())
    }
    fn af_set_mode(
        &mut self,
        _bus: &mut B,
        _mode: esp32_cam_hal::AfMode,
    ) -> Result<(), CameraError> {
        Ok(())
    }
    fn af_trigger(&mut self, _bus: &mut B) -> Result<(), CameraError> {
        Ok(())
    }
    fn af_get_status(&mut self, _bus: &mut B) -> Result<esp32_cam_hal::AfStatus, CameraError> {
        Ok(esp32_cam_hal::AfStatus {
            raw: 0x00,
            focused: false,
            busy: true,
        })
    }
}

#[cfg(feature = "sensors")]
impl<B: esp32_cam_sccb::SccbBus> esp32_cam_sensors::CameraSensor<B> for BusyAfSensor {
    fn model(&self) -> esp32_cam_types::CameraModel {
        esp32_cam_types::CameraModel::Ov5640
    }
    fn id(&self) -> &esp32_cam_types::SensorId {
        &self.id
    }
    fn status(&self) -> &esp32_cam_types::CameraStatus {
        &self.status
    }
    fn status_mut(&mut self) -> &mut esp32_cam_types::CameraStatus {
        &mut self.status
    }
    fn reset(&mut self, _bus: &mut B) -> Result<(), CameraError> {
        Ok(())
    }
    fn set_pixformat(&mut self, _bus: &mut B, _pf: PixelFormat) -> Result<(), CameraError> {
        Ok(())
    }
    fn set_framesize(&mut self, _bus: &mut B, fs: FrameSize) -> Result<(), CameraError> {
        self.status.framesize = fs;
        Ok(())
    }
    fn af_is_supported(&self) -> bool {
        true
    }
    fn af_init(
        &mut self,
        _bus: &mut B,
        _config: &esp32_cam_hal::AfConfig,
    ) -> Result<(), CameraError> {
        Ok(())
    }
    fn af_set_mode(
        &mut self,
        _bus: &mut B,
        _mode: esp32_cam_hal::AfMode,
    ) -> Result<(), CameraError> {
        Ok(())
    }
    fn af_trigger(&mut self, _bus: &mut B) -> Result<(), CameraError> {
        Ok(())
    }
    fn af_get_status(&mut self, _bus: &mut B) -> Result<esp32_cam_hal::AfStatus, CameraError> {
        Ok(esp32_cam_hal::AfStatus {
            raw: 0x00,
            focused: false,
            busy: true,
        })
    }
}

#[test]
fn test_driver_af_wait_times_out_at_default_2000ms() {
    let bus: MockSccbBus<64> = MockSccbBus::new();
    let cfg = esp32_cam_hal::CameraConfig {
        frame_size: FrameSize::Qvga,
        pixel_format: PixelFormat::Rgb565,
        ..esp32_cam_hal::CameraConfig::default()
    };
    let mut driver: esp32_cam_hal::CameraDriver<_, _, _, _, 2, 1024> =
        esp32_cam_hal::CameraDriver::new(
            esp32_cam_hal::WroverKitPins,
            bus,
            BusyAfSensor::new(),
            cfg,
        )
        .init()
        .expect("init");
    assert!(driver.af_is_supported());
    assert_eq!(driver.af_init(esp32_cam_hal::AfConfig::default()), Ok(()));
    let mut clock = FakeClock::new();
    assert_eq!(driver.af_wait(None, &mut clock), Err(CameraError::Timeout));
    assert!(clock.now >= 2000);
    assert!(clock.ticks >= 400);
}

#[cfg(feature = "sensors")]
struct SimOv5640McuBus {
    inner: MockSccbBus<8192>,
}

#[cfg(feature = "sensors")]
impl esp32_cam_sccb::SccbBus for SimOv5640McuBus {
    fn read_reg8(&mut self, slv_addr: u8, reg: u8) -> Result<u8, CameraError> {
        self.inner.read_reg8(slv_addr, reg)
    }
    fn write_reg8(&mut self, slv_addr: u8, reg: u8, val: u8) -> Result<(), CameraError> {
        self.inner.write_reg8(slv_addr, reg, val)
    }
    fn read_reg16(&mut self, slv_addr: u8, reg: u16) -> Result<u8, CameraError> {
        self.inner.read_reg16(slv_addr, reg)
    }
    fn write_reg16(&mut self, slv_addr: u8, reg: u16, val: u8) -> Result<(), CameraError> {
        self.inner.write_reg16(slv_addr, reg, val)?;
        // Simulate OV5640 on-chip MCU transitions:
        // 0x3000=0x00 releases MCU -> FW_STATUS (0x3029) becomes IDLE (0x70).
        if reg == 0x3000 && val == 0x00 {
            self.inner.preset_reg16(slv_addr, 0x3029, 0x70);
        }
        // Writing CMD_MAIN (0x3022) triggers MCU command -> clears ACK (0x3023)
        // and reaches FOCUSED (0x10) on trigger (0x03) or continuous (0x04).
        if reg == 0x3022 {
            self.inner.preset_reg16(slv_addr, 0x3023, 0x00);
            if val == 0x03 || val == 0x04 {
                self.inner.preset_reg16(slv_addr, 0x3029, 0x10);
            }
        }
        Ok(())
    }
    fn delay_ms(&mut self, ms: u32) {
        self.inner.delay_ms(ms);
    }
}

#[cfg(feature = "sensors")]
#[test]
fn test_ov5640_implements_camera_autofocus_via_driver() {
    let bus = SimOv5640McuBus {
        inner: MockSccbBus::new(),
    };
    let cfg = esp32_cam_hal::CameraConfig {
        frame_size: FrameSize::Qvga,
        pixel_format: PixelFormat::Rgb565,
        ..esp32_cam_hal::CameraConfig::default()
    };
    let mut driver: esp32_cam_hal::CameraDriver<_, _, _, _, 2, 1024> =
        esp32_cam_hal::CameraDriver::new(
            esp32_cam_hal::WroverKitPins,
            bus,
            esp32_cam_sensors::ov5640::Ov5640::new(),
            cfg,
        )
        .init()
        .expect("init");
    assert!(driver.af_is_supported());
    assert_eq!(driver.af_init(esp32_cam_hal::AfConfig::default()), Ok(()));
    assert_eq!(driver.af_trigger(), Ok(()));
    let mut clock = FakeClock::new();
    let st = driver.af_wait(Some(100), &mut clock).expect("af_wait");
    assert!(st.focused);
    assert!(!st.busy);
    assert_eq!(
        driver.af_set_manual_position(128),
        Err(CameraError::NotSupported)
    );
}

#[test]
fn test_saved_camera_settings_32byte_codec_and_crc() {
    use esp32_cam_hal::{SavedCameraSettings, SAVED_CAMERA_SETTINGS_BYTES};
    use esp32_cam_types::CameraStatus;

    assert_eq!(SAVED_CAMERA_SETTINGS_BYTES, 32);

    let status = CameraStatus {
        framesize: FrameSize::Hd,
        scale: true,
        binning: true,
        quality: 15,
        brightness: -2,
        contrast: 2,
        saturation: -1,
        sharpness: 1,
        denoise: 4,
        special_effect: 3,
        wb_mode: 2,
        awb: false,
        awb_gain: false,
        aec: false,
        aec2: true,
        ae_level: -2,
        aec_value: 742,
        agc: false,
        agc_gain: 19,
        gainceiling: GainCeiling::Gain32x as u8,
        bpc: true,
        wpc: false,
        raw_gma: false,
        lenc: false,
        hmirror: true,
        vflip: true,
        dcw: false,
        colorbar: true,
    };
    let original = SavedCameraSettings {
        status,
        pixformat: PixelFormat::Jpeg,
    };

    let bytes = original.to_bytes();
    assert_eq!(bytes.len(), SAVED_CAMERA_SETTINGS_BYTES);
    let decoded = SavedCameraSettings::from_bytes(&bytes).expect("valid 32-byte payload decodes");
    assert_eq!(decoded, original);

    // Flip 1 bit in payload and confirm CRC32 rejects with CorruptedFrame.
    let mut flipped_payload = bytes;
    flipped_payload[4] ^= 0x01;
    assert_eq!(
        SavedCameraSettings::from_bytes(&flipped_payload),
        Err(CameraError::CorruptedFrame)
    );

    // Flip 1 bit in trailing CRC32 and confirm rejection.
    let mut flipped_crc = bytes;
    flipped_crc[31] ^= 0x80;
    assert_eq!(
        SavedCameraSettings::from_bytes(&flipped_crc),
        Err(CameraError::CorruptedFrame)
    );
}

#[cfg(feature = "sensors")]
struct ToggleFailSccbBus<const CAP: usize> {
    inner: MockSccbBus<CAP>,
    fail_io: bool,
}

#[cfg(feature = "sensors")]
impl<const CAP: usize> ToggleFailSccbBus<CAP> {
    const fn new() -> Self {
        Self {
            inner: MockSccbBus::new(),
            fail_io: false,
        }
    }
}

#[cfg(feature = "sensors")]
impl<const CAP: usize> esp32_cam_sccb::SccbBus for ToggleFailSccbBus<CAP> {
    fn read_reg8(&mut self, slv_addr: u8, reg: u8) -> Result<u8, CameraError> {
        if self.fail_io {
            return Err(CameraError::I2cError);
        }
        self.inner.read_reg8(slv_addr, reg)
    }

    fn write_reg8(&mut self, slv_addr: u8, reg: u8, val: u8) -> Result<(), CameraError> {
        if self.fail_io {
            return Err(CameraError::I2cError);
        }
        self.inner.write_reg8(slv_addr, reg, val)
    }

    fn read_reg16(&mut self, slv_addr: u8, reg: u16) -> Result<u8, CameraError> {
        if self.fail_io {
            return Err(CameraError::I2cError);
        }
        self.inner.read_reg16(slv_addr, reg)
    }

    fn write_reg16(&mut self, slv_addr: u8, reg: u16, val: u8) -> Result<(), CameraError> {
        if self.fail_io {
            return Err(CameraError::I2cError);
        }
        self.inner.write_reg16(slv_addr, reg, val)
    }

    fn delay_ms(&mut self, ms: u32) {
        self.inner.delay_ms(ms);
    }
}

#[cfg(feature = "sensors")]
#[test]
fn test_driver_save_and_load_from_store_applies_all_26_setters() {
    use esp32_cam_hal::{CameraConfig, CameraDriver, InMemorySettingsStore, WroverKitPins};
    use esp32_cam_sensors::ov2640::Ov2640;

    let bus: ToggleFailSccbBus<16384> = ToggleFailSccbBus::new();
    let cfg = CameraConfig {
        frame_size: FrameSize::Vga,
        pixel_format: PixelFormat::Jpeg,
        jpeg_quality: 14,
        ..CameraConfig::default()
    };
    let mut driver: CameraDriver<_, _, _, _, 2, 1024> =
        CameraDriver::new(WroverKitPins, bus, Ov2640::new(), cfg)
            .init()
            .expect("init ov2640");

    // Mutate supported OV2640 controls across all control families.
    driver.with_sensor_and_bus(|s, b| {
        HalCameraSensor::set_ae_level(s, b, 2).expect("ae_level");
        HalCameraSensor::set_aec2(s, b, true).expect("aec2");
        HalCameraSensor::set_aec_value(s, b, 512).expect("aec_value");
        HalCameraSensor::set_agc_gain(s, b, 12).expect("agc_gain");
        HalCameraSensor::set_awb_gain(s, b, false).expect("awb_gain");
        HalCameraSensor::set_bpc(s, b, true).expect("bpc");
        HalCameraSensor::set_brightness(s, b, 1).expect("brightness");
        HalCameraSensor::set_colorbar(s, b, true).expect("colorbar");
        HalCameraSensor::set_contrast(s, b, -1).expect("contrast");
        HalCameraSensor::set_dcw(s, b, false).expect("dcw");
        HalCameraSensor::set_exposure_ctrl(s, b, false).expect("exposure_ctrl");
        HalCameraSensor::set_framesize(s, b, FrameSize::Qvga).expect("framesize");
        HalCameraSensor::set_gain_ctrl(s, b, false).expect("gain_ctrl");
        HalCameraSensor::set_gainceiling(s, b, GainCeiling::Gain16x).expect("gainceiling");
        HalCameraSensor::set_hmirror(s, b, true).expect("hmirror");
        HalCameraSensor::set_lenc(s, b, false).expect("lenc");
        HalCameraSensor::set_quality(s, b, 18).expect("quality");
        HalCameraSensor::set_raw_gma(s, b, false).expect("raw_gma");
        HalCameraSensor::set_saturation(s, b, 2).expect("saturation");
        HalCameraSensor::set_special_effect(s, b, 2).expect("special_effect");
        HalCameraSensor::set_vflip(s, b, true).expect("vflip");
        HalCameraSensor::set_wb_mode(s, b, 3).expect("wb_mode");
        HalCameraSensor::set_whitebal(s, b, false).expect("whitebal");
        HalCameraSensor::set_wpc(s, b, false).expect("wpc");
        // Verify unsupported OV2640 controls return NotSupported cleanly.
        assert_eq!(
            HalCameraSensor::set_sharpness(s, b, 1),
            Err(CameraError::NotSupported)
        );
        assert_eq!(
            HalCameraSensor::set_denoise(s, b, 1),
            Err(CameraError::NotSupported)
        );
    });

    let mut store: InMemorySettingsStore<4> = InMemorySettingsStore::new();
    driver
        .save_to_store(&mut store, "cam0")
        .expect("save_to_store");

    // Reset sensor back to power-on defaults and change controls away from saved state.
    driver.with_sensor_and_bus(|s, b| {
        HalCameraSensor::reset(s, b).expect("reset");
        HalCameraSensor::set_brightness(s, b, -2).expect("mutate brightness");
        HalCameraSensor::set_hmirror(s, b, false).expect("mutate hmirror");
        HalCameraSensor::set_vflip(s, b, false).expect("mutate vflip");
        HalCameraSensor::set_quality(s, b, 30).expect("mutate quality");
        HalCameraSensor::set_colorbar(s, b, false).expect("mutate colorbar");
    });

    // Reload from store: unsupported sharpness/denoise must be skipped cleanly.
    driver
        .load_from_store(&store, "cam0")
        .expect("load_from_store");
    let st = *driver.sensor().status();
    assert_eq!(st.ae_level, 2);
    assert!(st.aec2);
    assert_eq!(st.aec_value, 512);
    assert_eq!(st.agc_gain, 12);
    assert!(!st.awb_gain);
    assert!(st.bpc);
    assert_eq!(st.brightness, 1);
    assert!(st.colorbar);
    assert_eq!(st.contrast, -1);
    assert!(!st.dcw);
    assert!(!st.aec);
    assert_eq!(st.framesize, FrameSize::Qvga);
    assert!(!st.agc);
    assert_eq!(st.gainceiling, GainCeiling::Gain16x as u8);
    assert!(st.hmirror);
    assert!(!st.lenc);
    assert_eq!(st.quality, 18);
    assert!(!st.raw_gma);
    assert_eq!(st.saturation, 2);
    assert_eq!(st.special_effect, 2);
    assert!(st.vflip);
    assert_eq!(st.wb_mode, 3);
    assert!(!st.awb);
    assert!(!st.wpc);
    assert_eq!(driver.config().frame_size, FrameSize::Qvga);
    assert_eq!(driver.config().jpeg_quality, 18);

    // Bus I2cError must abort load_from_store immediately.
    driver.bus_mut().fail_io = true;
    assert_eq!(
        driver.load_from_store(&store, "cam0"),
        Err(CameraError::I2cError)
    );
}

#[cfg(feature = "sensors")]
#[test]
fn test_driver_reconfigure_updates_format_size_and_clears_pool() {
    use esp32_cam_hal::{CameraConfig, CameraDriver, WroverKitPins};
    use esp32_cam_sensors::ov2640::Ov2640;

    let bus: MockSccbBus<16384> = MockSccbBus::new();
    let initial_cfg = CameraConfig {
        frame_size: FrameSize::Qvga,
        pixel_format: PixelFormat::Rgb565,
        jpeg_quality: 12,
        fb_count: 2,
        ..CameraConfig::default()
    };
    let mut driver: CameraDriver<_, _, _, _, 2, 1024> =
        CameraDriver::new(WroverKitPins, bus, Ov2640::new(), initial_cfg)
            .init()
            .expect("init ov2640");

    driver
        .pool_mut()
        .push_frame(&[1, 2, 3, 4], 320, 240, PixelFormat::Rgb565, 100)
        .expect("push queued frame");
    assert_eq!(driver.pool().available_frames(), 1);

    // Invalid config (fb_count > COUNT) must fail and leave prior config untouched.
    let invalid_cfg = CameraConfig {
        frame_size: FrameSize::Hd,
        pixel_format: PixelFormat::Jpeg,
        fb_count: 9,
        ..CameraConfig::default()
    };
    assert_eq!(
        driver.reconfigure(invalid_cfg),
        Err(CameraError::InvalidArg)
    );
    assert_eq!(driver.config().frame_size, FrameSize::Qvga);
    assert_eq!(driver.config().pixel_format, PixelFormat::Rgb565);
    assert_eq!(driver.pool().available_frames(), 1);

    let tx_before = driver.bus().transaction_count();
    let hd_jpeg_cfg = CameraConfig {
        frame_size: FrameSize::Hd,
        pixel_format: PixelFormat::Jpeg,
        jpeg_quality: 10,
        fb_count: 2,
        ..CameraConfig::default()
    };
    driver
        .reconfigure(hd_jpeg_cfg)
        .expect("reconfigure HD JPEG");
    assert_eq!(driver.pool().available_frames(), 0);
    assert_eq!(driver.config().frame_size, FrameSize::Hd);
    assert_eq!(driver.config().pixel_format, PixelFormat::Jpeg);
    assert_eq!(driver.config().jpeg_quality, 10);
    assert_eq!(driver.sensor().status().framesize, FrameSize::Hd);
    assert_eq!(driver.sensor().status().quality, 10);
    assert!(
        driver.bus().transaction_count() > tx_before,
        "reconfigure must write new format and size registers to the sensor"
    );
}

#[test]
fn test_driver_set_psram_mode_updates_config_and_dma_alignment() {
    use esp32_cam_hal::{CameraConfig, CameraDriver, WroverKitPins};

    let bus: MockSccbBus<256> = MockSccbBus::new();
    let cfg = CameraConfig {
        frame_size: FrameSize::Qvga,
        pixel_format: PixelFormat::Rgb565,
        psram_dma_mode: false,
        ..CameraConfig::default()
    };
    let mut driver: CameraDriver<_, _, _, _, 2, 1024> =
        CameraDriver::new(WroverKitPins, bus, BusyAfSensor::new(), cfg)
            .init()
            .expect("init driver");

    assert!(!driver.psram_mode());
    driver.set_psram_mode(true).expect("enable psram mode");
    assert!(driver.psram_mode());
    assert!(driver.config().psram_dma_mode);
    assert!(driver.dma_config().is_some());

    driver.set_psram_mode(false).expect("disable psram mode");
    assert!(!driver.psram_mode());
    assert!(!driver.config().psram_dma_mode);
    assert!(driver.dma_config().is_some());

    // Verify start_streaming_with_ring arms a static DmaRing and stops cleanly on drop.
    let dma_cfg = *driver.dma_config().expect("dma_cfg");
    let node_size = dma_cfg.dma_node_buffer_size;
    let half_size = dma_cfg.dma_half_buffer_size;
    let desc_cnt = (half_size * 2) / node_size;
    let descs = Box::leak(
        (0..desc_cnt)
            .map(|_| esp32_cam_ll::Lldesc::empty())
            .collect::<Vec<_>>()
            .into_boxed_slice(),
    );
    let dma_buf = Box::leak(vec![0u8; desc_cnt * node_size].into_boxed_slice());
    let ring = Box::leak(Box::new(
        esp32_cam_ll::DmaRing::new(descs, dma_buf, node_size).expect("build DmaRing"),
    ));
    {
        let capture = driver
            .start_streaming_with_ring(ring)
            .expect("start_streaming_with_ring");
        assert!(capture.is_running());
        assert_eq!(capture.node_size(), node_size);
    }
    assert!(!ring.is_armed());
}

#[test]
fn test_frame_pool_take_timeout_returns_frame_before_deadline_and_times_out_when_empty() {
    use esp32_cam_hal::{FramePool, GrabMode, MAX_GDMA_RESETS};

    assert_eq!(MAX_GDMA_RESETS, 3);

    // 1. Immediate arrival returns frame before deadline with zero polls.
    let mut pool: FramePool<2, 64> = FramePool::new(GrabMode::WhenEmpty);
    pool.push_frame(&[0xFF, 0xD8, 0xFF, 0xD9], 320, 240, PixelFormat::Jpeg, 55)
        .expect("push frame");
    let mut clock = FakeClock::new();
    let mut polls = 0u32;
    {
        let guard = pool
            .take_timeout(50, &mut clock, || {
                polls += 1;
                Ok(())
            })
            .expect("frame returned before deadline");
        assert_eq!(guard.as_slice(), &[0xFF, 0xD8, 0xFF, 0xD9]);
        assert_eq!(polls, 0);
        assert_eq!(clock.now, 0);
    }

    // 2. Empty pool times out once elapsed >= timeout_ms.
    let mut empty_clock = FakeClock::new();
    let mut empty_polls = 0u32;
    let err = pool
        .take_timeout(20, &mut empty_clock, || {
            empty_polls += 1;
            Ok(())
        })
        .expect_err("empty pool must time out");
    assert_eq!(err, CameraError::Timeout);
    assert!(empty_clock.now >= 20);
    assert!(empty_polls >= 20);

    // 3. Delayed arrival before deadline via take_timeout_with_reset succeeds with 0 resets.
    let mut delayed_clock = FakeClock::new();
    let mut delayed_polls = 0u32;
    let mut resets = 0u8;
    {
        let guard = pool
            .take_timeout_with_reset(
                20,
                &mut delayed_clock,
                |p| {
                    delayed_polls += 1;
                    if delayed_polls == 3 {
                        p.push_frame(&[0xAA, 0xBB], 160, 120, PixelFormat::Grayscale, 99)?;
                    }
                    Ok(())
                },
                || {
                    resets += 1;
                    Ok(())
                },
            )
            .expect("delayed arrival before deadline succeeds");
        assert_eq!(guard.as_slice(), &[0xAA, 0xBB]);
        assert_eq!(delayed_polls, 3);
        assert_eq!(resets, 0);
        assert!(delayed_clock.now < 20);
    }

    // 4. Exhausting empty windows triggers at most MAX_GDMA_RESETS (3) resets before Timeout.
    let mut reset_clock = FakeClock::new();
    let mut reset_count = 0u8;
    let reset_err = pool
        .take_timeout_with_reset(
            5,
            &mut reset_clock,
            |_p| Ok(()),
            || {
                reset_count += 1;
                Ok(())
            },
        )
        .expect_err("exhausted resets must time out");
    assert_eq!(reset_err, CameraError::Timeout);
    assert_eq!(reset_count, MAX_GDMA_RESETS);
}

#[cfg(feature = "alloc")]
#[test]
fn test_dynamic_frame_pool_16byte_alignment_and_grab_latest() {
    use esp32_cam_hal::{DynamicFramePool, FbLocation, FrameAllocator, GrabMode};

    struct RecordingAllocator {
        calls: Vec<(usize, FbLocation)>,
    }

    impl FrameAllocator for RecordingAllocator {
        fn allocate(&mut self, bytes: usize, location: FbLocation) -> Result<Vec<u8>, CameraError> {
            self.calls.push((bytes, location));
            Ok(vec![0u8; bytes])
        }
    }

    let mut alloc = RecordingAllocator { calls: Vec::new() };
    let mut pool = DynamicFramePool::new_with_allocator(
        2,
        137,
        GrabMode::Latest,
        FbLocation::Psram,
        &mut alloc,
    )
    .expect("create DynamicFramePool");
    assert_eq!(alloc.calls.len(), 2);
    assert!(alloc.calls.iter().all(|&(_, loc)| loc == FbLocation::Psram));
    assert_eq!(pool.location(), FbLocation::Psram);
    assert_eq!(pool.free_count(), 2);

    // Push 3 frames into 2-slot GrabMode::Latest pool; oldest is evicted cleanly.
    pool.push_frame(&[1, 2, 3, 4], 320, 240, PixelFormat::Jpeg, 10)
        .expect("push 1");
    pool.push_frame(&[5, 6, 7, 8], 320, 240, PixelFormat::Jpeg, 20)
        .expect("push 2");
    pool.push_frame(&[9, 10, 11, 12], 320, 240, PixelFormat::Jpeg, 30)
        .expect("push 3");

    {
        let guard = pool.take().expect("take latest frame");
        assert_eq!(guard.as_slice(), &[9, 10, 11, 12]);
        assert_eq!(guard.timestamp_us(), 30);
        assert_eq!(
            (guard.as_slice().as_ptr() as usize) % 16,
            0,
            "DynamicFramePool buffer pointer must be 16-byte aligned"
        );
    }
    assert_eq!(pool.free_count(), 2);
    assert_eq!(pool.available_frames(), 0);
}

#[test]
fn test_camera_driver_accepts_esp32_s2_s3_and_s31_backends() {
    use esp32_cam_hal::{
        BoardPins, CameraConfig, CameraDriver, CameraLlBackend, CameraPins, Esp32S3WroomPins,
        SocCameraBackend, TargetChip, WroverKitPins,
    };
    use esp32_cam_ll::DmaElement;

    let raw_jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0xFF, 0xD9, 0xAA, 0xBB];
    let expected_jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0xFF, 0xD9];

    let mut esp32_dma = [0u8; 40];
    for (idx, &byte) in raw_jpeg.iter().enumerate() {
        let el = DmaElement::new(byte, 0);
        esp32_dma[idx * 4..idx * 4 + 4].copy_from_slice(&el.0);
    }

    let cfg = CameraConfig {
        pixel_format: PixelFormat::Jpeg,
        frame_size: FrameSize::Qvga,
        psram_dma_mode: false,
        ..CameraConfig::default()
    };

    // 1. ESP32 (I2S0 4-byte-per-sample DMA)
    let esp32_drv: CameraDriver<_, _, _, _, 2, 256> = CameraDriver::new(
        WroverKitPins::PINS,
        MockSccbBus::<64>::new(),
        BusyAfSensor::new(),
        cfg,
    );
    assert!(esp32_drv.i2s().is_some());
    assert!(matches!(
        esp32_drv.backend(),
        Some(SocCameraBackend::Esp32(_))
    ));
    let mut esp32_stream = esp32_drv
        .init()
        .expect("esp32 init")
        .start_streaming()
        .expect("esp32 start");
    {
        let frame = esp32_stream
            .capture_frame(&[&esp32_dma])
            .expect("esp32 capture");
        assert_eq!(frame.as_slice(), &expected_jpeg);
    }
    let _ = esp32_stream
        .stop_streaming()
        .deinit()
        .expect("esp32 deinit");

    // 2. ESP32-S2 (I2S0 1-byte-per-item DMA, 64-byte align)
    let s2_pins = CameraPins {
        chip: TargetChip::Esp32S2,
        pwdn: None,
        reset: None,
        xclk: 15,
        siod: 4,
        sioc: 5,
        d0: 11,
        d1: 9,
        d2: 8,
        d3: 10,
        d4: 12,
        d5: 18,
        d6: 17,
        d7: 16,
        vsync: 6,
        href: 7,
        pclk: 13,
        flash_led: None,
    };
    let s2_drv: CameraDriver<_, _, _, _, 2, 256> =
        CameraDriver::new(s2_pins, MockSccbBus::<64>::new(), BusyAfSensor::new(), cfg);
    assert!(s2_drv.i2s().is_none());
    assert!(matches!(
        s2_drv.backend(),
        Some(SocCameraBackend::Esp32S2(_))
    ));
    assert_eq!(s2_drv.backend().expect("s2 backend").dma_align(), 64);
    let mut s2_stream = s2_drv
        .init()
        .expect("s2 init")
        .start_streaming()
        .expect("s2 start");
    {
        let frame = s2_stream.capture_frame(&[&raw_jpeg]).expect("s2 capture");
        assert_eq!(frame.as_slice(), &expected_jpeg);
    }
    let _ = s2_stream.stop_streaming().deinit().expect("s2 deinit");

    // 3. ESP32-S3 (LCD_CAM + GDMA)
    let s3_drv: CameraDriver<_, _, _, _, 2, 256> = CameraDriver::new(
        Esp32S3WroomPins::PINS,
        MockSccbBus::<64>::new(),
        BusyAfSensor::new(),
        cfg,
    );
    assert!(s3_drv.i2s().is_none());
    assert!(matches!(
        s3_drv.backend(),
        Some(SocCameraBackend::Esp32S3(_))
    ));
    let mut s3_stream = s3_drv
        .init()
        .expect("s3 init")
        .start_streaming()
        .expect("s3 start");
    {
        let frame = s3_stream.capture_frame(&[&raw_jpeg]).expect("s3 capture");
        assert_eq!(frame.as_slice(), &expected_jpeg);
    }
    let s3_uninit = s3_stream.stop_streaming().deinit().expect("s3 deinit");
    if let Some(SocCameraBackend::Esp32S3(s3)) = s3_uninit.backend() {
        assert!(s3.xclk_pin_detached_low());
    } else {
        panic!("expected Esp32S3 backend");
    }

    // 4. ESP32-S31 (LCD_CAM + AXI GDMA + HP_SYS_CLKRST, GPIO 0..=62)
    let s31_pins = CameraPins {
        chip: TargetChip::Esp32S31,
        pwdn: Some(61),
        reset: Some(62),
        xclk: 50,
        siod: 4,
        sioc: 5,
        d0: 51,
        d1: 52,
        d2: 53,
        d3: 54,
        d4: 55,
        d5: 56,
        d6: 57,
        d7: 58,
        vsync: 59,
        href: 60,
        pclk: 13,
        flash_led: None,
    };
    let s31_drv: CameraDriver<_, _, _, _, 2, 256> =
        CameraDriver::new(s31_pins, MockSccbBus::<64>::new(), BusyAfSensor::new(), cfg);
    assert!(s31_drv.i2s().is_none());
    assert!(matches!(
        s31_drv.backend(),
        Some(SocCameraBackend::Esp32S31(_))
    ));
    assert_eq!(s31_drv.backend().expect("s31 backend").dma_align(), 64);
    let mut s31_stream = s31_drv
        .init()
        .expect("s31 init")
        .start_streaming()
        .expect("s31 start");
    {
        let frame = s31_stream.capture_frame(&[&raw_jpeg]).expect("s31 capture");
        assert_eq!(frame.as_slice(), &expected_jpeg);
    }
    let s31_uninit = s31_stream.stop_streaming().deinit().expect("s31 deinit");
    if let Some(SocCameraBackend::Esp32S31(s31)) = s31_uninit.backend() {
        assert!(s31.xclk_pin_detached_low());
    } else {
        panic!("expected Esp32S31 backend");
    }
}

#[test]
fn test_s3_and_s31_driver_reconfigure_and_set_psram_mode() {
    use esp32_cam_hal::{
        BoardPins, CameraConfig, CameraDriver, CameraLlBackend, CameraPins, Esp32S3WroomPins,
        SocCameraBackend, TargetChip,
    };

    let init_cfg = CameraConfig {
        pixel_format: PixelFormat::Jpeg,
        frame_size: FrameSize::Qvga,
        psram_dma_mode: false,
        fb_count: 2,
        ..CameraConfig::default()
    };

    // 1. ESP32-S3: set_psram_mode(true), reconfigure Jpeg/Qvga -> Rgb565/Vga, rollback on invalid config.
    let mut s3_drv: CameraDriver<_, _, _, _, 2, 256> = CameraDriver::new(
        Esp32S3WroomPins::PINS,
        MockSccbBus::<128>::new(),
        BusyAfSensor::new(),
        init_cfg,
    )
    .init()
    .expect("s3 init");
    assert!(matches!(
        s3_drv.backend(),
        Some(SocCameraBackend::Esp32S3(_))
    ));
    assert!(!s3_drv.psram_mode());
    assert_eq!(s3_drv.dma_config().expect("s3 dma").dma_bytes_per_item, 1);

    s3_drv
        .set_psram_mode(true)
        .expect("s3 set_psram_mode(true)");
    assert!(s3_drv.psram_mode());
    assert!(s3_drv.backend().expect("s3 backend").psram_mode());
    let s3_psram_dma = *s3_drv.dma_config().expect("s3 psram dma");
    assert_eq!(s3_psram_dma.dma_bytes_per_item, 1);
    assert_eq!(s3_psram_dma.dma_half_buffer_cnt, (320 * 240) / 1024);

    let s3_rgb_vga = CameraConfig {
        pixel_format: PixelFormat::Rgb565,
        frame_size: FrameSize::Vga,
        psram_dma_mode: true,
        fb_count: 2,
        ..CameraConfig::default()
    };
    s3_drv
        .reconfigure(s3_rgb_vga)
        .expect("s3 reconfigure Rgb565/Vga");
    assert_eq!(s3_drv.config().pixel_format, PixelFormat::Rgb565);
    assert_eq!(s3_drv.config().frame_size, FrameSize::Vga);
    assert_eq!(s3_drv.sensor().status.framesize, FrameSize::Vga);
    let s3_vga_dma = *s3_drv.dma_config().expect("s3 vga dma");
    assert_eq!(s3_vga_dma.dma_bytes_per_item, 1);
    assert_eq!(s3_vga_dma.image_size, 640 * 480 * 2);

    // Invalid config (fb_count > COUNT) must fail atomically without mutating state.
    let invalid_s3_cfg = CameraConfig {
        pixel_format: PixelFormat::Jpeg,
        frame_size: FrameSize::Hd,
        psram_dma_mode: false,
        fb_count: 9,
        ..CameraConfig::default()
    };
    assert_eq!(
        s3_drv.reconfigure(invalid_s3_cfg),
        Err(CameraError::InvalidArg)
    );
    assert_eq!(s3_drv.config().pixel_format, PixelFormat::Rgb565);
    assert_eq!(s3_drv.config().frame_size, FrameSize::Vga);
    assert!(s3_drv.psram_mode());
    assert!(s3_drv.backend().expect("s3 backend").psram_mode());
    assert_eq!(*s3_drv.dma_config().expect("s3 dma"), s3_vga_dma);

    // 2. ESP32-S31 with pin_xclk = 50 (GPIO 0..=62): set_psram_mode(true), reconfigure + xclk change, rollback on invalid config.
    let s31_pins = CameraPins {
        chip: TargetChip::Esp32S31,
        pwdn: Some(61),
        reset: Some(62),
        xclk: 50,
        siod: 4,
        sioc: 5,
        d0: 51,
        d1: 52,
        d2: 53,
        d3: 54,
        d4: 55,
        d5: 56,
        d6: 57,
        d7: 58,
        vsync: 59,
        href: 60,
        pclk: 13,
        flash_led: None,
    };
    let mut s31_drv: CameraDriver<_, _, _, _, 2, 256> = CameraDriver::new(
        s31_pins,
        MockSccbBus::<128>::new(),
        BusyAfSensor::new(),
        init_cfg,
    )
    .init()
    .expect("s31 init");
    assert!(matches!(
        s31_drv.backend(),
        Some(SocCameraBackend::Esp32S31(_))
    ));
    assert!(!s31_drv.psram_mode());

    s31_drv
        .set_psram_mode(true)
        .expect("s31 set_psram_mode(true)");
    assert!(s31_drv.psram_mode());
    assert!(s31_drv.backend().expect("s31 backend").psram_mode());
    assert_eq!(
        s31_drv
            .dma_config()
            .expect("s31 psram dma")
            .dma_bytes_per_item,
        1
    );

    let s31_rgb_vga = CameraConfig {
        xclk_freq_hz: 16_000_000,
        pixel_format: PixelFormat::Rgb565,
        frame_size: FrameSize::Vga,
        psram_dma_mode: true,
        fb_count: 2,
        ..CameraConfig::default()
    };
    s31_drv
        .reconfigure(s31_rgb_vga)
        .expect("s31 reconfigure Rgb565/Vga with pin_xclk=50");
    assert_eq!(s31_drv.config().xclk_freq_hz, 16_000_000);
    assert_eq!(s31_drv.config().pixel_format, PixelFormat::Rgb565);
    assert_eq!(s31_drv.config().frame_size, FrameSize::Vga);
    assert_eq!(s31_drv.sensor().status.framesize, FrameSize::Vga);
    let s31_vga_dma = *s31_drv.dma_config().expect("s31 vga dma");
    assert_eq!(s31_vga_dma.dma_bytes_per_item, 1);
    assert_eq!(s31_vga_dma.image_size, 640 * 480 * 2);

    // Invalid config (unsupported ledc_timer + unsupported format) must fail and preserve prior config/backend state.
    let invalid_s31_xclk = CameraConfig {
        ledc_timer: 9,
        pixel_format: PixelFormat::Jpeg,
        frame_size: FrameSize::Hd,
        psram_dma_mode: false,
        fb_count: 2,
        ..CameraConfig::default()
    };
    assert_eq!(
        s31_drv.reconfigure(invalid_s31_xclk),
        Err(CameraError::InvalidArg)
    );
    assert_eq!(s31_drv.config().xclk_freq_hz, 16_000_000);
    assert_eq!(s31_drv.config().pixel_format, PixelFormat::Rgb565);
    assert_eq!(s31_drv.config().frame_size, FrameSize::Vga);
    assert!(s31_drv.psram_mode());
    assert!(s31_drv.backend().expect("s31 backend").psram_mode());
    assert_eq!(*s31_drv.dma_config().expect("s31 dma"), s31_vga_dma);
}

#[test]
fn test_driver_capture_recovers_pr871_ov3660_padded_jpeg_eoi() {
    use esp32_cam_hal::{BoardPins, CameraConfig, CameraDriver, Esp32S3WroomPins, WroverKitPins};
    use esp32_cam_ll::DmaElement;

    // 1. ESP32 I2S0 path: 8-byte JPEG in half 0 followed by 5 zero-padded halves
    //    (40 trailing unpacked zero bytes > 32-byte last DMA half window).
    let expected_esp32 = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0xFF, 0xD9];
    let mut half0_dma = [0u8; 32];
    for (idx, &byte) in expected_esp32.iter().enumerate() {
        let el = DmaElement::new(byte, 0);
        half0_dma[idx * 4..idx * 4 + 4].copy_from_slice(&el.0);
    }
    let zero_dma = [0u8; 32];

    let esp32_cfg = CameraConfig {
        pixel_format: PixelFormat::Jpeg,
        frame_size: FrameSize::Qvga,
        psram_dma_mode: false,
        ..CameraConfig::default()
    };
    let mut esp32_stream: CameraDriver<_, _, _, _, 2, 256> = CameraDriver::new(
        WroverKitPins::PINS,
        MockSccbBus::<64>::new(),
        BusyAfSensor::new(),
        esp32_cfg,
    )
    .init()
    .expect("esp32 init")
    .start_streaming()
    .expect("esp32 start");
    {
        let frame = esp32_stream
            .capture_frame(&[
                &half0_dma, &zero_dma, &zero_dma, &zero_dma, &zero_dma, &zero_dma,
            ])
            .expect("PR #871 OV3660 padded EOI must recover on ESP32");
        assert_eq!(frame.len(), expected_esp32.len());
        assert_eq!(frame.as_slice(), &expected_esp32);
    }

    // 2. ESP32-S3 PSRAM direct-DMA path: 10-byte JPEG in half 0 followed by 2 full
    //    16-byte zero-padded halves (EOI at offset 8..10, tail window covers 31..48).
    let expected_s3 = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0xFF, 0xD9];
    let mut s3_half0 = [0u8; 16];
    s3_half0[..expected_s3.len()].copy_from_slice(&expected_s3);
    let s3_zero_half = [0u8; 16];

    let s3_cfg = CameraConfig {
        pixel_format: PixelFormat::Jpeg,
        frame_size: FrameSize::Qvga,
        psram_dma_mode: true,
        ..CameraConfig::default()
    };
    let mut s3_stream: CameraDriver<_, _, _, _, 2, 256> = CameraDriver::new(
        Esp32S3WroomPins::PINS,
        MockSccbBus::<64>::new(),
        BusyAfSensor::new(),
        s3_cfg,
    )
    .init()
    .expect("s3 init")
    .start_streaming()
    .expect("s3 start");
    {
        let frame = s3_stream
            .capture_frame(&[&s3_half0, &s3_zero_half, &s3_zero_half])
            .expect("PR #871 OV3660 padded EOI must recover in PSRAM mode");
        assert_eq!(frame.len(), expected_s3.len());
        assert_eq!(frame.as_slice(), &expected_s3);
    }
}
