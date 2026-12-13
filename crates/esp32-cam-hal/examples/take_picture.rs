//! Pure-Rust host-verified counterpart to Espressif's `examples/camera_example/main/take_picture.c`.
//!
//! Demonstrates `WroverKitPins`, `PixelFormat::Rgb565`, `FrameSize::Qvga`,
//! `fb_count = 1`, `CameraFbLocation::Psram`, 20 MHz `XCLK`, `CameraDriver::init`,
//! optional `CameraAutofocus` probing (`af_is_supported` / `af_init`), streaming
//! capture with automatic RAII `FrameGuard` buffer return, and clean teardown.

#![forbid(unsafe_code)]

use esp32_cam_hal::{
    AfConfig, AfMode, CameraConfig, CameraDriver, CameraError, CameraFbLocation, GrabMode,
    PixelFormat, Uninitialized, WroverKitPins,
};
use esp32_cam_ll::DmaElement;
use esp32_cam_sccb::MockSccbBus;
use esp32_cam_types::{CameraConvMode, FrameSize};

#[cfg(not(feature = "sensors"))]
use esp32_cam_hal::{CameraAutofocus, HalCameraSensor, HalOv2640Sensor};
#[cfg(not(feature = "sensors"))]
use esp32_cam_sccb::SccbBus;
#[cfg(not(feature = "sensors"))]
use esp32_cam_types::{CameraModel, CameraStatus, GainCeiling, SensorId};

const QVGA_WIDTH: usize = 320;
const QVGA_HEIGHT: usize = 240;
const QVGA_RGB565_BYTES: usize = QVGA_WIDTH * QVGA_HEIGHT * 2;
const ROW_BYTES: usize = QVGA_WIDTH * 2;
const ROW_DMA_BYTES: usize = ROW_BYTES * 4;
const DEMO_CAPTURE_COUNT: usize = 3;

#[cfg(not(feature = "sensors"))]
struct DemoOv2640(HalOv2640Sensor);

#[cfg(not(feature = "sensors"))]
impl DemoOv2640 {
    fn new() -> Self {
        Self(HalOv2640Sensor::new())
    }
}

#[cfg(not(feature = "sensors"))]
impl<B: SccbBus> HalCameraSensor<B> for DemoOv2640 {
    fn model(&self) -> CameraModel {
        HalCameraSensor::<B>::model(&self.0)
    }

    fn id(&self) -> &SensorId {
        HalCameraSensor::<B>::id(&self.0)
    }

    fn status(&self) -> &CameraStatus {
        HalCameraSensor::<B>::status(&self.0)
    }

    fn status_mut(&mut self) -> &mut CameraStatus {
        HalCameraSensor::<B>::status_mut(&mut self.0)
    }

    fn reset(&mut self, bus: &mut B) -> Result<(), CameraError> {
        HalCameraSensor::<B>::reset(&mut self.0, bus)
    }

    fn set_pixformat(&mut self, bus: &mut B, pixformat: PixelFormat) -> Result<(), CameraError> {
        HalCameraSensor::<B>::set_pixformat(&mut self.0, bus, pixformat)
    }

    fn set_framesize(&mut self, bus: &mut B, framesize: FrameSize) -> Result<(), CameraError> {
        HalCameraSensor::<B>::set_framesize(&mut self.0, bus, framesize)
    }

    fn set_gainceiling(
        &mut self,
        bus: &mut B,
        gainceiling: GainCeiling,
    ) -> Result<(), CameraError> {
        HalCameraSensor::<B>::set_gainceiling(&mut self.0, bus, gainceiling)
    }

    fn set_quality(&mut self, bus: &mut B, quality: i32) -> Result<(), CameraError> {
        HalCameraSensor::<B>::set_quality(&mut self.0, bus, quality)
    }

    fn set_bpc(&mut self, bus: &mut B, enable: bool) -> Result<(), CameraError> {
        HalCameraSensor::<B>::set_bpc(&mut self.0, bus, enable)
    }

    fn set_wpc(&mut self, bus: &mut B, enable: bool) -> Result<(), CameraError> {
        HalCameraSensor::<B>::set_wpc(&mut self.0, bus, enable)
    }

    fn set_lenc(&mut self, bus: &mut B, enable: bool) -> Result<(), CameraError> {
        HalCameraSensor::<B>::set_lenc(&mut self.0, bus, enable)
    }
}

#[cfg(not(feature = "sensors"))]
impl<B: SccbBus> CameraAutofocus<B> for DemoOv2640 {}

#[cfg(feature = "sensors")]
type DemoSensor = esp32_cam_sensors::ov2640::Ov2640;

#[cfg(not(feature = "sensors"))]
type DemoSensor = DemoOv2640;

fn build_sensor() -> DemoSensor {
    DemoSensor::new()
}

/// Packs one RGB565 scanline (`640` bytes) into 20 MHz ESP32 I2S0 high-speed
/// DMA elements (`4` bytes per byte, `sample1` at byte offset 2).
fn build_synthetic_qvga_row_dma() -> [u8; ROW_DMA_BYTES] {
    let mut dma = [0u8; ROW_DMA_BYTES];
    let mut px = 0usize;
    while px < QVGA_WIDTH {
        // Synthetic RGB565 big-endian gradient bar across the row.
        let r5 = ((px * 31) / (QVGA_WIDTH - 1)) as u16;
        let g6 = ((px * 63) / (QVGA_WIDTH - 1)) as u16;
        let b5 = 31u16.saturating_sub(r5);
        let rgb565 = (r5 << 11) | (g6 << 5) | b5;
        let [hi, lo] = rgb565.to_be_bytes();

        let hi_off = (px * 2) * 4;
        let lo_off = (px * 2 + 1) * 4;
        dma[hi_off..hi_off + 4].copy_from_slice(&DmaElement::new(hi, 0).0);
        dma[lo_off..lo_off + 4].copy_from_slice(&DmaElement::new(lo, 0).0);
        px += 1;
    }
    dma
}

fn main() -> Result<(), CameraError> {
    let bus: MockSccbBus<512> = MockSccbBus::new();
    let sensor = build_sensor();
    let config = CameraConfig {
        xclk_freq_hz: 20_000_000,
        ledc_timer: 0,
        ledc_channel: 0,
        pixel_format: PixelFormat::Rgb565,
        frame_size: FrameSize::Qvga,
        jpeg_quality: 12,
        fb_count: 1,
        fb_location: CameraFbLocation::Psram,
        grab_mode: GrabMode::WhenEmpty,
        conv_mode: CameraConvMode::Disable,
        psram_dma_mode: false,
    };

    let uninit_driver: CameraDriver<
        WroverKitPins,
        MockSccbBus<512>,
        Uninitialized,
        DemoSensor,
        1,
        QVGA_RGB565_BYTES,
    > = CameraDriver::new(WroverKitPins, bus, sensor, config);

    let mut init_driver = uninit_driver.init()?;

    if init_driver.af_is_supported() {
        let af_cfg = AfConfig {
            mode: AfMode::Auto,
            timeout_ms: 2_000,
        };
        init_driver.af_init(af_cfg)?;
        println!("AF initialized (AUTO mode)");
    } else {
        println!("AF: not supported by this sensor");
    }

    let mut streaming_driver = init_driver.start_streaming()?;
    let row_dma = build_synthetic_qvga_row_dma();
    let frame_chunks: [&[u8]; QVGA_HEIGHT] = [row_dma.as_slice(); QVGA_HEIGHT];

    for capture_idx in 1..=DEMO_CAPTURE_COUNT {
        let pic = streaming_driver.capture_frame(&frame_chunks)?;
        println!(
            "Picture {capture_idx}/{DEMO_CAPTURE_COUNT} taken! {}x{} {:?}, size: {} bytes",
            pic.width(),
            pic.height(),
            pic.format(),
            pic.len(),
        );
        // Dropping the RAII `FrameGuard` automatically returns the buffer slot to `FramePool`.
        drop(pic);
    }

    let init_driver = streaming_driver.stop_streaming();
    let _uninit_driver = init_driver.deinit()?;
    println!("take_picture example finished cleanly.");
    Ok(())
}
