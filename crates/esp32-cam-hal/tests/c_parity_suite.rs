//! 10-case C Unity test parity suite mirroring every `TEST_CASE` in
//! `test/test_camera.c` (both pre-migration `ad60e5a` and upstream Espressif
//! `esp32-camera`).

#![forbid(unsafe_code)]

use core::cell::RefCell;

use esp32_cam_conversions::{
    decode_jpeg_to_rgb565_scaled, decode_jpeg_to_rgb888_scaled, encode_rgb565_to_jpeg,
    encode_yuv422_to_jpeg, parse_jpeg_dimensions, rgb565_to_rgb888, unpack_rgb565_be_full,
    validate_jpeg_frame, yuv422_to_rgb888, JpegScale, Rgb565Order,
};
use esp32_cam_hal::{
    verify_jpeg_eoi, verify_jpeg_soi, CameraConfig, CameraDriver, CameraError, CameraFbLocation,
    FrameSize, GrabMode, PixelFormat, Uninitialized, WroverKitPins, JPEG_EOI_MARKER,
};
use esp32_cam_ll::DmaElement;
use esp32_cam_sccb::{MockSccbBus, SccbBus, SccbTransaction};
use esp32_cam_types::{CameraConvMode, CameraSccbAddr, SccbPhase};

#[cfg(not(feature = "sensors"))]
use esp32_cam_hal::{HalCameraSensor, HalOv2640Sensor};
#[cfg(not(feature = "sensors"))]
use esp32_cam_types::{CameraModel, CameraStatus, GainCeiling, SensorId};

const FIXTURE_ODD_227X149: &[u8] =
    include_bytes!("../../esp32-cam-conversions/tests/fixtures/libjpeg_odd_227x149.jpg");
const FIXTURE_INSIDE_320X240: &[u8] =
    include_bytes!("../../esp32-cam-conversions/tests/fixtures/esp32_cam_test_inside_qvga.jpg");
const FIXTURE_OUTSIDE_480X320: &[u8] =
    include_bytes!("../../esp32-cam-conversions/tests/fixtures/esp32_cam_test_outside_480x320.jpg");

const QQVGA_W: usize = 160;
const QQVGA_H: usize = 120;
const QQVGA_2BPP_BYTES: usize = QQVGA_W * QQVGA_H * 2;
const JPEG_POOL_CAP: usize = 32_768;

#[cfg(not(feature = "sensors"))]
struct ParityOv2640 {
    inner: HalOv2640Sensor,
    status: CameraStatus,
}

#[cfg(not(feature = "sensors"))]
impl ParityOv2640 {
    fn new() -> Self {
        Self {
            inner: HalOv2640Sensor::new(),
            status: CameraStatus::default(),
        }
    }
}

#[cfg(not(feature = "sensors"))]
impl<B: SccbBus> HalCameraSensor<B> for ParityOv2640 {
    fn model(&self) -> CameraModel {
        HalCameraSensor::<B>::model(&self.inner)
    }

    fn id(&self) -> &SensorId {
        HalCameraSensor::<B>::id(&self.inner)
    }

    fn status(&self) -> &CameraStatus {
        &self.status
    }

    fn status_mut(&mut self) -> &mut CameraStatus {
        &mut self.status
    }

    fn reset(&mut self, bus: &mut B) -> Result<(), CameraError> {
        HalCameraSensor::<B>::reset(&mut self.inner, bus)
    }

    fn set_pixformat(&mut self, bus: &mut B, _pixformat: PixelFormat) -> Result<(), CameraError> {
        bus.write_reg8(CameraSccbAddr::OV2640, 0xFF, 0x00)
    }

    fn set_framesize(&mut self, bus: &mut B, framesize: FrameSize) -> Result<(), CameraError> {
        bus.write_reg8(CameraSccbAddr::OV2640, 0xFF, 0x00)?;
        self.status.framesize = framesize;
        Ok(())
    }

    fn set_gainceiling(
        &mut self,
        _bus: &mut B,
        gainceiling: GainCeiling,
    ) -> Result<(), CameraError> {
        self.status.gainceiling = gainceiling as u8;
        Ok(())
    }

    fn set_quality(&mut self, bus: &mut B, quality: i32) -> Result<(), CameraError> {
        HalCameraSensor::<B>::set_quality(&mut self.inner, bus, quality)?;
        self.status.quality = quality.clamp(0, 63) as u8;
        Ok(())
    }

    fn set_bpc(&mut self, bus: &mut B, enable: bool) -> Result<(), CameraError> {
        HalCameraSensor::<B>::set_bpc(&mut self.inner, bus, enable)?;
        self.status.bpc = enable;
        Ok(())
    }

    fn set_wpc(&mut self, bus: &mut B, enable: bool) -> Result<(), CameraError> {
        HalCameraSensor::<B>::set_wpc(&mut self.inner, bus, enable)?;
        self.status.wpc = enable;
        Ok(())
    }

    fn set_lenc(&mut self, bus: &mut B, enable: bool) -> Result<(), CameraError> {
        HalCameraSensor::<B>::set_lenc(&mut self.inner, bus, enable)?;
        self.status.lenc = enable;
        Ok(())
    }
}

#[cfg(feature = "sensors")]
type ParitySensor = esp32_cam_sensors::ov2640::Ov2640;

#[cfg(not(feature = "sensors"))]
type ParitySensor = ParityOv2640;

fn new_parity_sensor() -> ParitySensor {
    ParitySensor::new()
}

/// Packs 2-byte-per-element standard-speed (`<= 10 MHz`) `YUYV` / `RGB565` DMA
/// stream (`DmaFilterKind::Yuyv`: extracts `[sample1, sample2]` per 4-byte word).
fn pack_dma_yuyv_10mhz(raw: &[u8]) -> Vec<u8> {
    let (pairs, rem) = raw.as_chunks::<2>();
    assert!(rem.is_empty());
    let mut out = Vec::with_capacity(raw.len() * 2);
    for pair in pairs {
        let el = DmaElement::new(pair[0], pair[1]);
        out.extend_from_slice(&el.0);
    }
    out
}

/// Packs 1-byte-per-element DMA stream (`DmaFilterKind::Jpeg` or 20 MHz
/// `DmaFilterKind::YuyvHighspeed`: extracts `sample1` per 4-byte word).
fn pack_dma_sample1(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() * 4);
    for &byte in raw {
        let el = DmaElement::new(byte, 0);
        out.extend_from_slice(&el.0);
    }
    out
}

fn assert_scaled_fixture_decode(fixture: &[u8], expected_dims: [(JpegScale, u16, u16); 4]) {
    for (scale, exp_w, exp_h) in expected_dims {
        let rgb888_len = usize::from(exp_w) * usize::from(exp_h) * 3;
        let mut rgb888 = vec![0u8; rgb888_len];
        let (w888, h888, written888) = decode_jpeg_to_rgb888_scaled(fixture, &mut rgb888, scale)
            .expect("RGB888 scaled decode must succeed");
        assert_eq!((w888, h888), (exp_w, exp_h));
        assert_eq!(written888, rgb888_len);

        let rgb565_len = usize::from(exp_w) * usize::from(exp_h) * 2;
        let mut rgb565_be = vec![0u8; rgb565_len];
        let (w_be, h_be, written_be) =
            decode_jpeg_to_rgb565_scaled(fixture, &mut rgb565_be, scale, Rgb565Order::BigEndian)
                .expect("RGB565 BE scaled decode must succeed");
        assert_eq!((w_be, h_be), (exp_w, exp_h));
        assert_eq!(written_be, rgb565_len);

        let mut rgb565_le = vec![0u8; rgb565_len];
        let (w_le, h_le, written_le) =
            decode_jpeg_to_rgb565_scaled(fixture, &mut rgb565_le, scale, Rgb565Order::LittleEndian)
                .expect("RGB565 LE scaled decode must succeed");
        assert_eq!((w_le, h_le), (exp_w, exp_h));
        assert_eq!(written_le, rgb565_len);

        // Verify BE and LE decode outputs are exact 16-bit byte-swaps of each other.
        let (be_pixels, be_rem) = rgb565_be.as_chunks::<2>();
        let (le_pixels, le_rem) = rgb565_le.as_chunks::<2>();
        assert!(be_rem.is_empty() && le_rem.is_empty());
        for (be_px, le_px) in be_pixels.iter().zip(le_pixels.iter()) {
            assert_eq!(be_px[0], le_px[1]);
            assert_eq!(be_px[1], le_px[0]);
        }
    }
}

/// Parity Case 1: mirrors `TEST_CASE("Camera driver init, deinit test", "[camera]")`.
#[test]
fn test_c_parity_01_init_deinit_cycle() {
    let bus: MockSccbBus<1024> = MockSccbBus::new();
    let cfg = CameraConfig {
        xclk_freq_hz: 20_000_000,
        pixel_format: PixelFormat::Rgb565,
        frame_size: FrameSize::Qvga,
        fb_count: 2,
        fb_location: CameraFbLocation::Psram,
        grab_mode: GrabMode::WhenEmpty,
        conv_mode: CameraConvMode::Disable,
        ..CameraConfig::default()
    };

    let mut driver: CameraDriver<
        WroverKitPins,
        MockSccbBus<1024>,
        Uninitialized,
        ParitySensor,
        2,
        1024,
    > = CameraDriver::new(WroverKitPins, bus, new_parity_sensor(), cfg);

    for _cycle in 0..3 {
        let init = driver.init().expect("camera init must succeed");
        assert!(init.dma_config().is_some());
        assert_eq!(init.pool().free_count(), 2);
        assert_eq!(init.pool().available_frames(), 0);

        let streaming = init
            .start_streaming()
            .expect("start streaming must succeed");
        let stopped = streaming.stop_streaming();
        driver = stopped.deinit().expect("camera deinit must succeed");

        assert!(driver.dma_config().is_none());
        assert_eq!(driver.pool().free_count(), 2);
        assert_eq!(driver.pool().available_frames(), 0);
    }
}

/// Parity Case 2: mirrors `TEST_CASE("Camera driver take RGB565 picture test", "[camera]")`.
#[test]
fn test_c_parity_02_take_rgb565_picture() {
    let bus: MockSccbBus<1024> = MockSccbBus::new();
    let cfg = CameraConfig {
        xclk_freq_hz: 10_000_000,
        pixel_format: PixelFormat::Rgb565,
        frame_size: FrameSize::Qqvga,
        fb_count: 2,
        fb_location: CameraFbLocation::Psram,
        grab_mode: GrabMode::WhenEmpty,
        ..CameraConfig::default()
    };

    let uninit: CameraDriver<
        WroverKitPins,
        MockSccbBus<1024>,
        Uninitialized,
        ParitySensor,
        2,
        QQVGA_2BPP_BYTES,
    > = CameraDriver::new(WroverKitPins, bus, new_parity_sensor(), cfg);

    let init = uninit.init().expect("RGB565 camera init");
    let mut streaming = init.start_streaming().expect("start RGB565 streaming");

    let mut expected_rgb565 = Vec::with_capacity(QQVGA_2BPP_BYTES);
    for y in 0..QQVGA_H {
        for x in 0..QQVGA_W {
            let r5 = ((x * 31) / (QQVGA_W - 1)) as u16;
            let g6 = ((y * 63) / (QQVGA_H - 1)) as u16;
            let b5 = (((x + y) * 31) / (QQVGA_W + QQVGA_H - 2)) as u16;
            let pixel = (r5 << 11) | (g6 << 5) | b5;
            expected_rgb565.extend_from_slice(&pixel.to_be_bytes());
        }
    }
    let dma_bytes = pack_dma_yuyv_10mhz(&expected_rgb565);
    let dma_chunks: Vec<&[u8]> = dma_bytes.chunks(QQVGA_W * 4).collect();

    {
        let pic = streaming
            .capture_frame(&dma_chunks)
            .expect("capture RGB565 frame");
        assert_eq!(pic.width(), QQVGA_W as u16);
        assert_eq!(pic.height(), QQVGA_H as u16);
        assert_eq!(pic.format(), PixelFormat::Rgb565);
        assert_eq!(pic.len(), QQVGA_2BPP_BYTES);
        assert_eq!(pic.as_slice(), expected_rgb565.as_slice());

        let mut rgb888 = vec![0u8; QQVGA_W * QQVGA_H * 3];
        let rgb888_len = rgb565_to_rgb888(
            pic.as_slice(),
            &mut rgb888,
            pic.width(),
            pic.height(),
            Rgb565Order::BigEndian,
        )
        .expect("RGB565 -> RGB888 conversion");
        assert_eq!(rgb888_len, QQVGA_W * QQVGA_H * 3);
        let (r0, g0, b0) = unpack_rgb565_be_full(expected_rgb565[0], expected_rgb565[1]);
        assert_eq!(&rgb888[0..3], &[r0, g0, b0]);

        let mut jpeg_buf = vec![0u8; 32_768];
        let jpeg_len = encode_rgb565_to_jpeg(
            pic.as_slice(),
            &mut jpeg_buf,
            pic.width(),
            pic.height(),
            50,
            Rgb565Order::BigEndian,
        )
        .expect("RGB565 -> JPEG encode");
        assert_eq!(
            validate_jpeg_frame(&jpeg_buf[..jpeg_len]),
            Some((QQVGA_W as u16, QQVGA_H as u16))
        );
    }

    assert_eq!(streaming.pool().free_count(), 2);
    assert_eq!(streaming.pool().available_frames(), 0);
    let _uninit = streaming.stop_streaming().deinit().expect("RGB565 deinit");
}

/// Parity Case 3: mirrors `TEST_CASE("Camera driver take YUV422 picture test", "[camera]")`.
#[test]
fn test_c_parity_03_take_yuv422_picture() {
    let bus: MockSccbBus<1024> = MockSccbBus::new();
    let cfg = CameraConfig {
        xclk_freq_hz: 10_000_000,
        pixel_format: PixelFormat::Yuv422,
        frame_size: FrameSize::Qqvga,
        fb_count: 2,
        fb_location: CameraFbLocation::Psram,
        grab_mode: GrabMode::WhenEmpty,
        ..CameraConfig::default()
    };

    let uninit: CameraDriver<
        WroverKitPins,
        MockSccbBus<1024>,
        Uninitialized,
        ParitySensor,
        2,
        QQVGA_2BPP_BYTES,
    > = CameraDriver::new(WroverKitPins, bus, new_parity_sensor(), cfg);

    let init = uninit.init().expect("YUV422 camera init");
    let mut streaming = init.start_streaming().expect("start YUV422 streaming");

    let mut expected_yuv422 = Vec::with_capacity(QQVGA_2BPP_BYTES);
    for y in 0..QQVGA_H {
        for x_pair in 0..(QQVGA_W / 2) {
            let y0 = (16 + ((x_pair * 219) / (QQVGA_W / 2))) as u8;
            let u = (64 + ((y * 128) / QQVGA_H)) as u8;
            let y1 = y0.saturating_add(1);
            let v = (192usize.saturating_sub((y * 128) / QQVGA_H)) as u8;
            expected_yuv422.extend_from_slice(&[y0, u, y1, v]);
        }
    }
    let dma_bytes = pack_dma_yuyv_10mhz(&expected_yuv422);
    let dma_chunks: Vec<&[u8]> = dma_bytes.chunks(QQVGA_W * 4).collect();

    {
        let pic = streaming
            .capture_frame(&dma_chunks)
            .expect("capture YUV422 frame");
        assert_eq!(pic.width(), QQVGA_W as u16);
        assert_eq!(pic.height(), QQVGA_H as u16);
        assert_eq!(pic.format(), PixelFormat::Yuv422);
        assert_eq!(pic.len(), QQVGA_2BPP_BYTES);
        assert_eq!(pic.as_slice(), expected_yuv422.as_slice());

        let mut rgb888 = vec![0u8; QQVGA_W * QQVGA_H * 3];
        let rgb888_len = yuv422_to_rgb888(pic.as_slice(), &mut rgb888, pic.width(), pic.height())
            .expect("YUV422 -> RGB888 conversion");
        assert_eq!(rgb888_len, QQVGA_W * QQVGA_H * 3);

        let mut jpeg_buf = vec![0u8; 32_768];
        let jpeg_len =
            encode_yuv422_to_jpeg(pic.as_slice(), &mut jpeg_buf, pic.width(), pic.height(), 50)
                .expect("YUV422 -> JPEG encode");
        assert_eq!(
            validate_jpeg_frame(&jpeg_buf[..jpeg_len]),
            Some((QQVGA_W as u16, QQVGA_H as u16))
        );
    }

    assert_eq!(streaming.pool().free_count(), 2);
    assert_eq!(streaming.pool().available_frames(), 0);
    let _uninit = streaming.stop_streaming().deinit().expect("YUV422 deinit");
}

/// Parity Case 4: mirrors `TEST_CASE("Camera driver take JPEG picture test", "[camera]")`.
#[test]
fn test_c_parity_04_take_jpeg_picture() {
    let bus: MockSccbBus<1024> = MockSccbBus::new();
    let cfg = CameraConfig {
        xclk_freq_hz: 20_000_000,
        pixel_format: PixelFormat::Jpeg,
        frame_size: FrameSize::Qvga,
        jpeg_quality: 12,
        fb_count: 2,
        fb_location: CameraFbLocation::Psram,
        grab_mode: GrabMode::WhenEmpty,
        ..CameraConfig::default()
    };

    let uninit: CameraDriver<
        WroverKitPins,
        MockSccbBus<1024>,
        Uninitialized,
        ParitySensor,
        2,
        JPEG_POOL_CAP,
    > = CameraDriver::new(WroverKitPins, bus, new_parity_sensor(), cfg);

    let init = uninit.init().expect("JPEG camera init");
    let mut streaming = init.start_streaming().expect("start JPEG streaming");

    let eoi_pos =
        verify_jpeg_eoi(FIXTURE_INSIDE_320X240, false).expect("fixture must contain EOI marker");
    let expected_trimmed = &FIXTURE_INSIDE_320X240[..eoi_pos + JPEG_EOI_MARKER.len()];

    // Append trailing DMA garbage bytes after EOI to verify trimming.
    let mut raw_with_padding = Vec::with_capacity(expected_trimmed.len() + 8);
    raw_with_padding.extend_from_slice(expected_trimmed);
    raw_with_padding.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0x00, 0xEE, 0xFF]);

    let dma_bytes = pack_dma_sample1(&raw_with_padding);
    let dma_chunks: Vec<&[u8]> = dma_bytes.chunks(4096).collect();

    {
        let pic = streaming
            .capture_frame(&dma_chunks)
            .expect("capture JPEG frame");
        assert_eq!(pic.width(), 320);
        assert_eq!(pic.height(), 240);
        assert_eq!(pic.format(), PixelFormat::Jpeg);
        assert_eq!(verify_jpeg_soi(pic.as_slice()), Some(0));
        assert!(pic.as_slice().ends_with(&JPEG_EOI_MARKER));
        assert_eq!(pic.as_slice(), expected_trimmed);
        assert_eq!(parse_jpeg_dimensions(pic.as_slice()), Some((320, 240)));

        let mut decoded = vec![0u8; 320 * 240 * 3];
        let (dec_w, dec_h, dec_len) =
            decode_jpeg_to_rgb888_scaled(pic.as_slice(), &mut decoded, JpegScale::None)
                .expect("decode captured JPEG");
        assert_eq!((dec_w, dec_h, dec_len), (320, 240, 320 * 240 * 3));
    }

    assert_eq!(streaming.pool().free_count(), 2);
    assert_eq!(streaming.pool().available_frames(), 0);
    let _uninit = streaming.stop_streaming().deinit().expect("JPEG deinit");
}

/// Parity Case 5: mirrors `TEST_CASE("Camera driver performance test", "[camera]")`.
#[test]
fn test_c_parity_05_driver_performance_throughput() {
    let bus: MockSccbBus<1024> = MockSccbBus::new();
    let cfg = CameraConfig {
        xclk_freq_hz: 20_000_000,
        pixel_format: PixelFormat::Jpeg,
        frame_size: FrameSize::Qvga,
        jpeg_quality: 12,
        fb_count: 2,
        fb_location: CameraFbLocation::Psram,
        grab_mode: GrabMode::WhenEmpty,
        ..CameraConfig::default()
    };

    let uninit: CameraDriver<
        WroverKitPins,
        MockSccbBus<1024>,
        Uninitialized,
        ParitySensor,
        2,
        JPEG_POOL_CAP,
    > = CameraDriver::new(WroverKitPins, bus, new_parity_sensor(), cfg);

    let init = uninit.init().expect("perf test camera init");
    let mut streaming = init.start_streaming().expect("start perf streaming");

    let dma_bytes = pack_dma_sample1(FIXTURE_INSIDE_320X240);
    let dma_chunks: Vec<&[u8]> = dma_bytes.chunks(4096).collect();

    let mut captured_count = 0usize;
    let mut prev_ts = 0u64;
    let mut prev_seq = 0u64;

    for _ in 0..20 {
        let pic = streaming
            .capture_frame(&dma_chunks)
            .expect("rapid frame capture must succeed");
        assert!(!pic.is_empty());
        assert_eq!(verify_jpeg_soi(pic.as_slice()), Some(0));
        assert!(pic.as_slice().ends_with(&JPEG_EOI_MARKER));
        assert!(
            pic.timestamp_us() > prev_ts,
            "timestamps must be strictly monotonic"
        );
        assert!(
            pic.sequence() > prev_seq,
            "frame sequences must be strictly monotonic"
        );
        prev_ts = pic.timestamp_us();
        prev_seq = pic.sequence();
        captured_count += 1;
        drop(pic);
        assert_eq!(streaming.pool().available_frames(), 0);
        assert_eq!(streaming.pool().free_count(), 2);
    }

    assert_eq!(captured_count, 20);
    assert_eq!(streaming.pool().available_frames(), 0);
    assert_eq!(streaming.pool().free_count(), 2);
    let _uninit = streaming.stop_streaming().deinit().expect("perf deinit");
}

/// Parity Case 6: mirrors `TEST_CASE("Conversions image 227x149 jpeg decode test", "[camera]")`.
#[test]
fn test_c_parity_06_decode_227x149_jpeg() {
    assert_scaled_fixture_decode(
        FIXTURE_ODD_227X149,
        [
            (JpegScale::None, 227, 149),
            (JpegScale::Half, 114, 75),
            (JpegScale::Quarter, 57, 38),
            (JpegScale::Eighth, 29, 19),
        ],
    );
}

/// Parity Case 7: mirrors `TEST_CASE("Conversions image 320x240 jpeg decode test", "[camera]")`.
#[test]
fn test_c_parity_07_decode_320x240_jpeg() {
    assert_scaled_fixture_decode(
        FIXTURE_INSIDE_320X240,
        [
            (JpegScale::None, 320, 240),
            (JpegScale::Half, 160, 120),
            (JpegScale::Quarter, 80, 60),
            (JpegScale::Eighth, 40, 30),
        ],
    );
}

/// Parity Case 8: mirrors `TEST_CASE("Conversions image 480x320 jpeg decode test", "[camera]")`.
#[test]
fn test_c_parity_08_decode_480x320_jpeg() {
    assert_scaled_fixture_decode(
        FIXTURE_OUTSIDE_480X320,
        [
            (JpegScale::None, 480, 320),
            (JpegScale::Half, 240, 160),
            (JpegScale::Quarter, 120, 80),
            (JpegScale::Eighth, 60, 40),
        ],
    );
}

/// Parity Case 9: mirrors
/// `TEST_CASE("Conversions bounded jpeg decode respects output size", "[camera]")`.
#[test]
fn test_c_parity_09_bounded_jpeg_decode_respects_output_size() {
    const SENTINEL: u8 = 0xA5;
    let cases = [
        (JpegScale::None, 227u16, 149u16),
        (JpegScale::Half, 114u16, 75u16),
        (JpegScale::Quarter, 57u16, 38u16),
        (JpegScale::Eighth, 29u16, 19u16),
    ];

    for (scale, exp_w, exp_h) in cases {
        let req_565 = usize::from(exp_w) * usize::from(exp_h) * 2;
        let req_888 = usize::from(exp_w) * usize::from(exp_h) * 3;
        let mut buf = vec![SENTINEL; req_888 + 1];

        // One byte short for RGB565 (BE & LE): rejected before any write occurs.
        assert_eq!(
            decode_jpeg_to_rgb565_scaled(
                FIXTURE_ODD_227X149,
                &mut buf[..req_565 - 1],
                scale,
                Rgb565Order::BigEndian,
            ),
            Err(CameraError::BufferTooSmall)
        );
        assert!(buf.iter().all(|&b| b == SENTINEL));

        assert_eq!(
            decode_jpeg_to_rgb565_scaled(
                FIXTURE_ODD_227X149,
                &mut buf[..req_565 - 1],
                scale,
                Rgb565Order::LittleEndian,
            ),
            Err(CameraError::BufferTooSmall)
        );
        assert!(buf.iter().all(|&b| b == SENTINEL));

        // One byte short for RGB888: rejected before any write occurs.
        assert_eq!(
            decode_jpeg_to_rgb888_scaled(FIXTURE_ODD_227X149, &mut buf[..req_888 - 1], scale),
            Err(CameraError::BufferTooSmall)
        );
        assert!(buf.iter().all(|&b| b == SENTINEL));

        // Exact size for RGB565 succeeds without touching trailing canary bytes.
        assert_eq!(
            decode_jpeg_to_rgb565_scaled(
                FIXTURE_ODD_227X149,
                &mut buf[..req_565],
                scale,
                Rgb565Order::BigEndian,
            ),
            Ok((exp_w, exp_h, req_565))
        );
        assert!(buf[req_565..].iter().all(|&b| b == SENTINEL));

        // Exact size for RGB888 succeeds without touching trailing canary byte.
        buf.fill(SENTINEL);
        assert_eq!(
            decode_jpeg_to_rgb888_scaled(FIXTURE_ODD_227X149, &mut buf[..req_888], scale),
            Ok((exp_w, exp_h, req_888))
        );
        assert_eq!(buf[req_888], SENTINEL);
    }
}

/// Shared I2C/SCCB bus handle backed by `RefCell<MockSccbBus<CAP>>`, mirroring
/// sharing a single initialized I2C peripheral (`embedded-hal-bus::i2c::RefCellDevice`)
/// between the camera sensor and a peer I2C peripheral on the same bus.
struct SharedI2cSccbBus<'a, const CAP: usize> {
    shared: &'a RefCell<MockSccbBus<CAP>>,
}

impl<'a, const CAP: usize> SharedI2cSccbBus<'a, CAP> {
    const fn new(shared: &'a RefCell<MockSccbBus<CAP>>) -> Self {
        Self { shared }
    }
}

impl<const CAP: usize> SccbBus for SharedI2cSccbBus<'_, CAP> {
    fn read_reg8(&mut self, slv_addr: u8, reg: u8) -> Result<u8, CameraError> {
        self.shared.borrow_mut().read_reg8(slv_addr, reg)
    }

    fn write_reg8(&mut self, slv_addr: u8, reg: u8, data: u8) -> Result<(), CameraError> {
        self.shared.borrow_mut().write_reg8(slv_addr, reg, data)
    }

    fn read_reg16(&mut self, slv_addr: u8, reg: u16) -> Result<u8, CameraError> {
        self.shared.borrow_mut().read_reg16(slv_addr, reg)
    }

    fn write_reg16(&mut self, slv_addr: u8, reg: u16, data: u8) -> Result<(), CameraError> {
        self.shared.borrow_mut().write_reg16(slv_addr, reg, data)
    }

    fn write_reg8_seq(
        &mut self,
        slv_addr: u8,
        start_reg: u8,
        data: &[u8],
    ) -> Result<(), CameraError> {
        self.shared
            .borrow_mut()
            .write_reg8_seq(slv_addr, start_reg, data)
    }

    fn write_reg16_seq(
        &mut self,
        slv_addr: u8,
        start_reg: u16,
        data: &[u8],
    ) -> Result<(), CameraError> {
        self.shared
            .borrow_mut()
            .write_reg16_seq(slv_addr, start_reg, data)
    }

    fn probe(&mut self, slv_addr: u8) -> Result<(), CameraError> {
        self.shared.borrow_mut().probe(slv_addr)
    }

    fn delay_ms(&mut self, ms: u32) {
        self.shared.borrow_mut().delay_ms(ms);
    }
}

/// Mock peer I2C temperature/EEPROM sensor sharing the same I2C bus at 7-bit
/// address `0x48`.
struct PeerI2cTempSensor<'a, const CAP: usize> {
    addr: u8,
    bus: SharedI2cSccbBus<'a, CAP>,
}

impl<'a, const CAP: usize> PeerI2cTempSensor<'a, CAP> {
    const fn new(addr: u8, bus: SharedI2cSccbBus<'a, CAP>) -> Self {
        Self { addr, bus }
    }

    fn read_temp_c(&mut self) -> Result<u8, CameraError> {
        self.bus.read_reg8(self.addr, 0x00)
    }

    fn write_config(&mut self, cfg: u8) -> Result<(), CameraError> {
        self.bus.write_reg8(self.addr, 0x01, cfg)
    }

    fn read_config(&mut self) -> Result<u8, CameraError> {
        self.bus.read_reg8(self.addr, 0x01)
    }
}

/// Parity Case 10: mirrors
/// `TEST_CASE("Camera driver uses an i2c port initialized by other devices test", "[camera]")`.
#[test]
fn test_c_parity_10_shared_i2c_bus_with_second_device() {
    const CAM_ADDR: u8 = CameraSccbAddr::OV2640; // 0x30
    const PEER_ADDR: u8 = 0x48;
    const UNUSED_ADDR: u8 = 0x50;

    let mut raw_bus: MockSccbBus<1024> = MockSccbBus::new();
    raw_bus.register_device_addr(CAM_ADDR);
    raw_bus.register_device_addr(PEER_ADDR);
    raw_bus.set_strict_ack(true);
    raw_bus.enable_bank_select(CAM_ADDR, 0xFF);
    raw_bus.preset_reg8_banked(CAM_ADDR, 0x01, 0x0A, 0x26);
    raw_bus.preset_reg8_banked(CAM_ADDR, 0x01, 0x0B, 0x42);
    raw_bus.preset_reg8_banked(CAM_ADDR, 0x01, 0x1C, 0x7F);
    raw_bus.preset_reg8_banked(CAM_ADDR, 0x01, 0x1D, 0xA2);
    raw_bus.preset_reg8(PEER_ADDR, 0x00, 25);
    raw_bus.preset_reg8(PEER_ADDR, 0x01, 0x60);

    let shared_bus = RefCell::new(raw_bus);
    let mut peer = PeerI2cTempSensor::new(PEER_ADDR, SharedI2cSccbBus::new(&shared_bus));

    // 1. Peer device actively uses the pre-initialized I2C bus before camera init.
    assert_eq!(peer.read_temp_c(), Ok(25));
    assert_eq!(peer.read_config(), Ok(0x60));
    assert_eq!(peer.write_config(0x64), Ok(()));

    // 2. Camera initializes on the exact same shared bus without re-owning or
    //    disrupting the peer peripheral.
    let cam_cfg = CameraConfig {
        xclk_freq_hz: 20_000_000,
        pixel_format: PixelFormat::Jpeg,
        frame_size: FrameSize::Qvga,
        jpeg_quality: 12,
        fb_count: 2,
        fb_location: CameraFbLocation::Psram,
        grab_mode: GrabMode::WhenEmpty,
        ..CameraConfig::default()
    };
    let cam_driver: CameraDriver<
        WroverKitPins,
        SharedI2cSccbBus<'_, 1024>,
        Uninitialized,
        ParitySensor,
        2,
        1024,
    > = CameraDriver::new(
        WroverKitPins,
        SharedI2cSccbBus::new(&shared_bus),
        new_parity_sensor(),
        cam_cfg,
    );
    let mut cam_init = cam_driver.init().expect("camera init on shared I2C bus");

    // 3. Interleaved transactions: peer reads/writes `0x48`, camera writes `0x30`,
    //    and peer verifies its registers were never clobbered.
    assert_eq!(peer.read_temp_c(), Ok(25));
    assert_eq!(peer.read_config(), Ok(0x64));
    assert_eq!(peer.write_config(0xA8), Ok(()));

    let quality_res = cam_init.with_sensor_and_bus(|sensor, bus| {
        #[cfg(feature = "sensors")]
        {
            esp32_cam_sensors::CameraSensor::set_quality(sensor, bus, 15)
        }
        #[cfg(not(feature = "sensors"))]
        {
            HalCameraSensor::set_quality(sensor, bus, 15)
        }
    });
    assert_eq!(quality_res, Ok(()));
    assert_eq!(peer.read_config(), Ok(0xA8));
    assert_eq!(peer.read_temp_c(), Ok(25));

    // 4. Camera deinitializes cleanly while leaving the shared I2C bus intact
    //    for subsequent peer device traffic.
    let _cam_uninit = cam_init.deinit().expect("camera deinit on shared bus");
    assert_eq!(peer.write_config(0x72), Ok(()));
    assert_eq!(peer.read_config(), Ok(0x72));

    // 5. Inspect transaction log: both 0x30 and 0x48 interleaved cleanly, zero
    //    transactions hit any stray address.
    let mut cam_tx = 0usize;
    let mut peer_tx = 0usize;
    let mut transitions = 0usize;
    let mut last_addr: Option<u8> = None;

    for tx in shared_bus.borrow().transactions() {
        let addr = match *tx {
            SccbTransaction::Read8 { slv_addr, .. }
            | SccbTransaction::Write8 { slv_addr, .. }
            | SccbTransaction::Write8Seq { slv_addr, .. }
            | SccbTransaction::Read16 { slv_addr, .. }
            | SccbTransaction::Write16 { slv_addr, .. }
            | SccbTransaction::Write16Seq { slv_addr, .. } => Some(slv_addr),
            SccbTransaction::DelayMs(_) => None,
            SccbTransaction::Failed { slv_addr, .. } => {
                panic!("unexpected failed transaction on shared bus for 0x{slv_addr:02X}")
            }
            _ => None,
        };
        if let Some(a) = addr {
            assert!(
                a == CAM_ADDR || a == PEER_ADDR,
                "unexpected slave address 0x{a:02X} on shared bus"
            );
            if a == CAM_ADDR {
                cam_tx += 1;
            } else {
                peer_tx += 1;
            }
            if last_addr.is_some_and(|prev| prev != a) {
                transitions += 1;
            }
            last_addr = Some(a);
        }
    }

    assert!(cam_tx > 0, "camera must issue SCCB transactions to 0x30");
    assert!(peer_tx >= 7, "peer must issue I2C transactions to 0x48");
    assert!(
        transitions >= 3,
        "camera and peer transactions must interleave cleanly across the shared bus"
    );

    // 6. Strict-ACK sanity check: probing an unregistered address returns NACK.
    let mut probe_handle = SharedI2cSccbBus::new(&shared_bus);
    assert_eq!(
        probe_handle.probe(UNUSED_ADDR),
        Err(CameraError::SccbNack {
            slv_addr: UNUSED_ADDR,
            phase: SccbPhase::DeviceAddr,
        })
    );
}
