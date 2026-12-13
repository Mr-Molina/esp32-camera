//! Integration tests for `CONV-22`: external JPEG fixture verification,
//! SWAR scanner `proptest` equivalence, and untrusted input mutation-fuzzing.
//!
//! All checked-in JPEG fixtures in `tests/fixtures/` originate from external
//! encoders (`Pillow`/`libjpeg` and historical upstream `a364a6a` test
//! captures) so decoder verification is never circular against our encoder.
//! Live `172.22.1.52` OV2640 hardware capture remains gated on `[HIL]` network
//! reachability (`README §2.1 Rule 5`).

// Not run under Miri. proptest persists failing cases to a file next to the
// test source, which calls `getcwd`; Miri's isolation forbids that and aborts
// the whole binary. Even with isolation off, hundreds of generated cases per
// property under the interpreter take longer than the job limit. The unit
// tests in src/ cover the same scanners and parsers under Miri with fixed
// inputs.
#![cfg(not(miri))]

#[cfg(test)]
mod conv22_tests {
    use esp32_cam_conversions::{
        decode_jpeg_to_rgb888, encode_rgb888_to_jpeg, frame_to_bmp, parse_jpeg_dimensions,
        validate_jpeg_frame, verify_jpeg_eoi, verify_jpeg_soi, PixelFormat, BMP_HEADER_LEN,
        JPEG_EOI_MARKER, JPEG_SOI_MARKER,
    };
    use proptest::prelude::{any, ProptestConfig};
    use proptest::{collection, prop_assert_eq, proptest, sample};

    const FIXTURE_W: u16 = 160;
    const FIXTURE_H: u16 = 120;
    const RGB_LEN: usize = (FIXTURE_W as usize) * (FIXTURE_H as usize) * 3;

    const OV2640_QQVGA_H2V1_FIXTURE: &[u8] = include_bytes!("fixtures/ov2640_qqvga_h2v1.jpg");
    const ESP32_CAM_INSIDE_QVGA_FIXTURE: &[u8] =
        include_bytes!("fixtures/esp32_cam_test_inside_qvga.jpg");
    const LIBJPEG_ODD_227X149_FIXTURE: &[u8] = include_bytes!("fixtures/libjpeg_odd_227x149.jpg");

    fn build_reference_rgb() -> Vec<u8> {
        let w = usize::from(FIXTURE_W);
        let h = usize::from(FIXTURE_H);
        let mut rgb = vec![0u8; RGB_LEN];
        for y in 0..h {
            for x in 0..w {
                let r = ((x * 255) / (w - 1)) as u8;
                let g = ((y * 255) / (h - 1)) as u8;
                let b = (((x + y) * 127) / (w + h - 2)) as u8;
                let idx = (y * w + x) * 3;
                rgb[idx] = r;
                rgb[idx + 1] = g;
                rgb[idx + 2] = b;
            }
        }
        rgb
    }

    fn collect_collapsed_header_markers(jpeg: &[u8]) -> Vec<u8> {
        assert!(
            jpeg.len() >= 4 && jpeg[0] == 0xFF && jpeg[1] == 0xD8,
            "JPEG buffer must start with SOI"
        );
        let mut out = vec![0xD8u8];
        let mut idx = 2usize;
        while idx < jpeg.len() {
            assert_eq!(jpeg[idx], 0xFF, "expected marker prefix 0xFF at {idx}");
            while idx < jpeg.len() && jpeg[idx] == 0xFF {
                idx += 1;
            }
            assert!(idx < jpeg.len(), "truncated marker byte at end of header");
            let marker = jpeg[idx];
            idx += 1;
            if out.last().copied() != Some(marker) {
                out.push(marker);
            }
            if marker == 0xDA || marker == 0xD9 {
                break;
            }
            assert!(
                idx + 2 <= jpeg.len(),
                "marker 0xFF{marker:02X} missing segment length"
            );
            let seg_len = usize::from(u16::from_be_bytes([jpeg[idx], jpeg[idx + 1]]));
            assert!(seg_len >= 2, "segment length {seg_len} must be >= 2");
            idx += seg_len;
        }
        out
    }

    fn compute_psnr(ref_rgb: &[u8], dec_rgb: &[u8]) -> f64 {
        assert_eq!(ref_rgb.len(), dec_rgb.len(), "RGB slice lengths must match");
        let mut sse = 0u64;
        for (&a, &b) in ref_rgb.iter().zip(dec_rgb.iter()) {
            let diff = i64::from(a) - i64::from(b);
            sse += (diff * diff) as u64;
        }
        if sse == 0 {
            return 99.0;
        }
        let mse = (sse as f64) / (ref_rgb.len() as f64);
        10.0 * ((255.0 * 255.0) / mse).log10()
    }

    fn naive_verify_jpeg_eoi_forward(buf: &[u8]) -> Option<usize> {
        buf.windows(2).position(|w| w == JPEG_EOI_MARKER)
    }

    fn naive_verify_jpeg_eoi_backward(buf: &[u8]) -> Option<usize> {
        buf.windows(2).rposition(|w| w == JPEG_EOI_MARKER)
    }

    #[test]
    fn test_ov2640_qqvga_h2v1_fixture_psnr_and_headers() {
        let ref_rgb = build_reference_rgb();
        assert_eq!(
            collect_collapsed_header_markers(OV2640_QQVGA_H2V1_FIXTURE),
            vec![0xD8, 0xDB, 0xC0, 0xC4, 0xDA],
            "APP0-stripped OV2640-layout fixture must follow SOI->DQT->SOF0->DHT->SOS"
        );
        assert_eq!(
            verify_jpeg_eoi(OV2640_QQVGA_H2V1_FIXTURE, false),
            Some(OV2640_QQVGA_H2V1_FIXTURE.len() - 2),
            "OV2640-layout fixture must terminate with EOI"
        );
        assert_eq!(
            validate_jpeg_frame(OV2640_QQVGA_H2V1_FIXTURE),
            Some((FIXTURE_W, FIXTURE_H)),
            "external Pillow/libjpeg 4:2:2 fixture must pass validate_jpeg_frame"
        );
        assert_eq!(
            parse_jpeg_dimensions(OV2640_QQVGA_H2V1_FIXTURE),
            Some((FIXTURE_W, FIXTURE_H)),
            "fixture dimensions must parse as 160x120"
        );
        let sof_pos = OV2640_QQVGA_H2V1_FIXTURE
            .windows(2)
            .position(|w| w == [0xFF, 0xC0])
            .expect("fixture must contain SOF0 marker");
        assert_eq!(
            OV2640_QQVGA_H2V1_FIXTURE[sof_pos + 11],
            0x21,
            "SOF0 Y sampling factor must be 0x21 (4:2:2 H2V1)"
        );

        let mut decoded = vec![0u8; RGB_LEN];
        let dec_len = decode_jpeg_to_rgb888(OV2640_QQVGA_H2V1_FIXTURE, &mut decoded)
            .expect("decode_jpeg_to_rgb888 must succeed on external H2V1 fixture");
        assert_eq!(dec_len, RGB_LEN, "decoded RGB888 byte length must match");
        let psnr = compute_psnr(&ref_rgb, &decoded);
        assert!(
            psnr > 30.0,
            "external H2V1 fixture PSNR must exceed 30 dB, got {psnr:.2} dB"
        );
    }

    #[test]
    fn test_upstream_esp32_cam_inside_qvga_fixture() {
        assert_eq!(
            ESP32_CAM_INSIDE_QVGA_FIXTURE.len(),
            18_832,
            "upstream test_inside.jpeg fixture must match 18,832-byte payload"
        );
        let markers = collect_collapsed_header_markers(ESP32_CAM_INSIDE_QVGA_FIXTURE);
        assert!(
            markers.contains(&0xE0) && markers.contains(&0xE1),
            "upstream camera capture must exercise APP0 + APP1 Exif segments: {markers:?}"
        );
        assert_eq!(
            parse_jpeg_dimensions(ESP32_CAM_INSIDE_QVGA_FIXTURE),
            Some((320, 240)),
            "upstream camera fixture dimensions must parse as 320x240 QVGA"
        );
        assert_eq!(
            validate_jpeg_frame(ESP32_CAM_INSIDE_QVGA_FIXTURE),
            Some((320, 240)),
            "upstream camera fixture must pass validate_jpeg_frame"
        );

        let expected_len = 320 * 240 * 3;
        let mut decoded = vec![0u8; expected_len];
        let dec_len = decode_jpeg_to_rgb888(ESP32_CAM_INSIDE_QVGA_FIXTURE, &mut decoded)
            .expect("decode_jpeg_to_rgb888 must decode upstream 320x240 camera capture");
        assert_eq!(
            dec_len, expected_len,
            "decoded QVGA RGB888 byte length must equal 320x240x3"
        );
    }

    #[test]
    fn test_upstream_libjpeg_odd_227x149_fixture() {
        assert_eq!(
            LIBJPEG_ODD_227X149_FIXTURE.len(),
            5_764,
            "upstream libjpeg testimg.jpeg fixture must match 5,764-byte payload"
        );
        assert_eq!(
            parse_jpeg_dimensions(LIBJPEG_ODD_227X149_FIXTURE),
            Some((227, 149)),
            "upstream libjpeg odd-MCU fixture dimensions must parse as 227x149"
        );
        assert_eq!(
            validate_jpeg_frame(LIBJPEG_ODD_227X149_FIXTURE),
            Some((227, 149)),
            "upstream libjpeg 227x149 fixture must pass validate_jpeg_frame"
        );

        let expected_len = 227 * 149 * 3;
        let mut decoded = vec![0u8; expected_len];
        let dec_len = decode_jpeg_to_rgb888(LIBJPEG_ODD_227X149_FIXTURE, &mut decoded)
            .expect("decode_jpeg_to_rgb888 must decode 227x149 odd-MCU libjpeg fixture");
        assert_eq!(
            dec_len, expected_len,
            "decoded 227x149 RGB888 byte length must equal 227x149x3"
        );
    }

    #[test]
    fn test_conv22_mutation_fuzz_sweep() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut scratch_rgb = vec![0u8; 64 * 64 * 3];
        let mut mutated = Vec::with_capacity(OV2640_QQVGA_H2V1_FIXTURE.len() + 16);

        for iter in 0..5_000usize {
            mutated.clear();
            let cut = (next_u64() as usize) % (OV2640_QQVGA_H2V1_FIXTURE.len() + 1);
            mutated.extend_from_slice(&OV2640_QQVGA_H2V1_FIXTURE[..cut]);
            let edits = 1 + ((next_u64() as usize) % 6);
            for _ in 0..edits {
                if !mutated.is_empty() {
                    let idx = (next_u64() as usize) % mutated.len();
                    mutated[idx] ^= (next_u64() & 0xFF) as u8;
                }
            }
            if iter % 3 == 0 && !mutated.is_empty() {
                let idx = (next_u64() as usize) % mutated.len();
                mutated[idx] = 0xFF;
            }
            let _ = verify_jpeg_soi(&mutated);
            let _ = verify_jpeg_eoi(&mutated, false);
            let _ = verify_jpeg_eoi(&mutated, true);
            let dims = parse_jpeg_dimensions(&mutated);
            let _ = validate_jpeg_frame(&mutated);
            if dims.is_none_or(|(w, h)| usize::from(w).saturating_mul(usize::from(h)) <= 64 * 64) {
                let _ = decode_jpeg_to_rgb888(&mutated, &mut scratch_rgb);
            }
        }
    }

    #[test]
    fn test_end_to_end_jpeg_to_bmp_via_frame_to_bmp() {
        let width = 8u16;
        let height = 8u16;
        let mut rgb_in = [0u8; 8 * 8 * 3];
        for i in 0..64 {
            rgb_in[i * 3] = 64;
            rgb_in[i * 3 + 1] = 128;
            rgb_in[i * 3 + 2] = 192;
        }

        let mut jpeg_buf = [0u8; 2048];
        let jpeg_len = encode_rgb888_to_jpeg(&rgb_in, &mut jpeg_buf, width, height, 90)
            .expect("encode_rgb888_to_jpeg should succeed");
        let jpeg_slice = &jpeg_buf[..jpeg_len];

        assert_eq!(
            verify_jpeg_soi(jpeg_slice),
            Some(0),
            "SOI marker must start at byte 0"
        );
        assert_eq!(
            verify_jpeg_eoi(jpeg_slice, true),
            Some(jpeg_len - 2),
            "EOI marker must appear at final 2 bytes"
        );
        assert_eq!(
            parse_jpeg_dimensions(jpeg_slice),
            Some((8, 8)),
            "8x8 JPEG dimensions must round-trip"
        );

        let mut bmp_buf = [0u8; BMP_HEADER_LEN + 8 * 8 * 3];
        let bmp_len = frame_to_bmp(jpeg_slice, &mut bmp_buf, width, height, PixelFormat::Jpeg)
            .expect("frame_to_bmp with PixelFormat::Jpeg should succeed");
        assert_eq!(
            bmp_len,
            BMP_HEADER_LEN + 8 * 8 * 3,
            "BMP output length must equal header plus RGB888 payload"
        );
        assert_eq!(&bmp_buf[0..2], b"BM", "BMP magic header must be BM");
        assert_eq!(
            u32::from_le_bytes([bmp_buf[2], bmp_buf[3], bmp_buf[4], bmp_buf[5]]) as usize,
            bmp_len,
            "BMP header file-size field must match serialized byte count"
        );
    }

    #[test]
    fn test_non_multiple_of_8_jpeg_dimensions_roundtrip() {
        let width = 10u16;
        let height = 6u16;
        let rgb_in = [150u8; 10 * 6 * 3];
        let mut jpeg_buf = [0u8; 2048];
        let jpeg_len = encode_rgb888_to_jpeg(&rgb_in, &mut jpeg_buf, width, height, 85)
            .expect("encode_rgb888_to_jpeg should succeed");
        let jpeg_slice = &jpeg_buf[..jpeg_len];

        assert_eq!(
            parse_jpeg_dimensions(jpeg_slice),
            Some((10, 6)),
            "non-MCU-aligned 10x6 dimensions must parse accurately"
        );

        let mut rgb_out = [0u8; 10 * 6 * 3];
        let dec_len = decode_jpeg_to_rgb888(jpeg_slice, &mut rgb_out)
            .expect("decode_jpeg_to_rgb888 should succeed");
        assert_eq!(
            dec_len,
            10 * 6 * 3,
            "decoded RGB888 length must match 10x6x3"
        );
        for &c in &rgb_out {
            assert!(
                (i32::from(c) - 150).abs() <= 8,
                "decoded channel {c} must stay within +/-8 of 150"
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn proptest_swar_scanners_and_untrusted_parsers(
            buf in collection::vec(any::<u8>(), 0..512),
        ) {
            prop_assert_eq!(
                verify_jpeg_soi(&buf),
                buf.windows(3).position(|w| w == JPEG_SOI_MARKER)
            );
            prop_assert_eq!(
                verify_jpeg_eoi(&buf, true),
                naive_verify_jpeg_eoi_forward(&buf)
            );
            prop_assert_eq!(
                verify_jpeg_eoi(&buf, false),
                naive_verify_jpeg_eoi_backward(&buf)
            );
            let dims = parse_jpeg_dimensions(&buf);
            let _ = validate_jpeg_frame(&buf);
            if dims.is_none_or(|(w, h)| {
                usize::from(w).saturating_mul(usize::from(h)) <= 64 * 64
            }) {
                let mut scratch_rgb = vec![0u8; 64 * 64 * 3];
                let _ = decode_jpeg_to_rgb888(&buf, &mut scratch_rgb);
            }
        }

        #[test]
        fn proptest_swar_scanners_marker_dense_alphabet(
            buf in collection::vec(
                sample::select(&[0x00u8, 0x01, 0xC0, 0xD8, 0xD9, 0xFF][..]),
                0..512,
            ),
        ) {
            prop_assert_eq!(
                verify_jpeg_soi(&buf),
                buf.windows(3).position(|w| w == JPEG_SOI_MARKER)
            );
            prop_assert_eq!(
                verify_jpeg_eoi(&buf, true),
                naive_verify_jpeg_eoi_forward(&buf)
            );
            prop_assert_eq!(
                verify_jpeg_eoi(&buf, false),
                naive_verify_jpeg_eoi_backward(&buf)
            );
            let _ = parse_jpeg_dimensions(&buf);
            let _ = validate_jpeg_frame(&buf);
        }
    }
}

#[test]
fn test_jpeg_cb_matches_slice_encoder_byte_for_byte() {
    use esp32_cam_conversions::{
        encode_grayscale_to_jpeg, encode_grayscale_to_jpeg_cb, encode_rgb888_to_jpeg,
        encode_rgb888_to_jpeg_cb, encode_yuv422_to_jpeg_cb, encode_yuv422_to_jpeg_with_range,
        Subsampling, YuvRange,
    };

    let (w_odd, h_odd) = (17u16, 13u16);
    let rgb: Vec<u8> = (0..(w_odd as usize * h_odd as usize * 3))
        .map(|i| ((i * 37) & 0xFF) as u8)
        .collect();
    let mut slice_buf = vec![0u8; 16384];
    let slice_len =
        encode_rgb888_to_jpeg(&rgb, &mut slice_buf, w_odd, h_odd, 80).expect("rgb888 slice encode");
    let mut cb_buf = Vec::new();
    let cb_len = encode_rgb888_to_jpeg_cb(&rgb, w_odd, h_odd, 80, |chunk| {
        cb_buf.extend_from_slice(chunk);
        Ok(())
    })
    .expect("rgb888 cb encode");
    assert_eq!(cb_len, slice_len);
    assert_eq!(&cb_buf[..], &slice_buf[..slice_len]);

    let gray: Vec<u8> = (0..(w_odd as usize * h_odd as usize))
        .map(|i| ((i * 53) & 0xFF) as u8)
        .collect();
    let g_slice_len = encode_grayscale_to_jpeg(&gray, &mut slice_buf, w_odd, h_odd, 75)
        .expect("grayscale slice encode");
    let mut g_cb = Vec::new();
    let g_cb_len = encode_grayscale_to_jpeg_cb(&gray, w_odd, h_odd, 75, |chunk| {
        g_cb.extend_from_slice(chunk);
        Ok(())
    })
    .expect("grayscale cb encode");
    assert_eq!(g_cb_len, g_slice_len);
    assert_eq!(&g_cb[..], &slice_buf[..g_slice_len]);

    let (w_even, h_even) = (16u16, 12u16);
    let yuv: Vec<u8> = (0..(w_even as usize * h_even as usize * 2))
        .map(|i| ((i * 29 + 16) & 0xFF) as u8)
        .collect();
    let y_slice_len = encode_yuv422_to_jpeg_with_range(
        &yuv,
        &mut slice_buf,
        w_even,
        h_even,
        85,
        Subsampling::H2V1,
        YuvRange::Full,
    )
    .expect("yuv422 slice encode");
    let mut y_cb = Vec::new();
    let y_cb_len = encode_yuv422_to_jpeg_cb(
        &yuv,
        w_even,
        h_even,
        85,
        Subsampling::H2V1,
        YuvRange::Full,
        |chunk| {
            y_cb.extend_from_slice(chunk);
            Ok(())
        },
    )
    .expect("yuv422 cb encode");
    assert_eq!(y_cb_len, y_slice_len);
    assert_eq!(&y_cb[..], &slice_buf[..y_slice_len]);
}

#[test]
fn test_jpeg_cb_propagates_callback_error_immediately() {
    use esp32_cam_conversions::encode_rgb888_to_jpeg_cb;
    use esp32_cam_types::CameraError;

    let rgb = vec![128u8; 16 * 16 * 3];
    let mut calls = 0usize;
    let res = encode_rgb888_to_jpeg_cb(&rgb, 16, 16, 80, |_chunk| {
        calls += 1;
        if calls >= 2 {
            return Err(CameraError::BufferTooSmall);
        }
        Ok(())
    });
    assert_eq!(res, Err(CameraError::BufferTooSmall));
    assert_eq!(calls, 2);
}

#[test]
fn test_encode_rgb565_be_and_le_roundtrip() {
    use esp32_cam_conversions::{
        decode_jpeg_to_rgb888, encode_rgb565_to_jpeg, encode_rgb565_to_jpeg_cb, Rgb565Order,
    };

    let (w, h) = (16u16, 16u16);
    let mut src_be = Vec::with_capacity(16 * 16 * 2);
    let mut src_le = Vec::with_capacity(16 * 16 * 2);
    for _ in 0..(16 * 16) {
        src_be.extend_from_slice(&[0xF8, 0x00]); // solid red BE
        src_le.extend_from_slice(&[0x00, 0xF8]); // solid red LE
    }
    let mut jpeg_be = vec![0u8; 8192];
    let len_be = encode_rgb565_to_jpeg(&src_be, &mut jpeg_be, w, h, 90, Rgb565Order::BigEndian)
        .expect("rgb565 BE encode");
    let mut jpeg_le = Vec::new();
    let len_le = encode_rgb565_to_jpeg_cb(&src_le, w, h, 90, Rgb565Order::LittleEndian, |chunk| {
        jpeg_le.extend_from_slice(chunk);
        Ok(())
    })
    .expect("rgb565 LE cb encode");
    assert_eq!(len_be, len_le);
    assert_eq!(&jpeg_be[..len_be], &jpeg_le[..]);

    let mut decoded = vec![0u8; 16 * 16 * 3];
    decode_jpeg_to_rgb888(&jpeg_be[..len_be], &mut decoded).expect("decode rgb565 jpeg");
    assert!(decoded[0] > 230, "expected red > 230, got {}", decoded[0]);
    assert!(decoded[1] < 25, "expected green < 25, got {}", decoded[1]);
    assert!(decoded[2] < 25, "expected blue < 25, got {}", decoded[2]);
}

#[test]
fn test_encode_frame_to_jpeg_handles_all_five_formats_and_passthrough() {
    use esp32_cam_conversions::{
        encode_frame_to_jpeg, encode_frame_to_jpeg_cb, encode_rgb888_to_jpeg, JpegEncodeOptions,
    };
    use esp32_cam_types::{CameraError, PixelFormat};

    let (w, h) = (16u16, 8u16);
    let opts = JpegEncodeOptions::default();
    let mut dst = vec![0u8; 16384];

    let rgb = vec![100u8; 16 * 8 * 3];
    assert!(encode_frame_to_jpeg(&rgb, &mut dst, w, h, PixelFormat::Rgb888, opts).is_ok());

    let rgb565 = vec![0x07u8; 16 * 8 * 2];
    assert!(encode_frame_to_jpeg(&rgb565, &mut dst, w, h, PixelFormat::Rgb565, opts).is_ok());

    let gray = vec![80u8; 16 * 8];
    assert!(encode_frame_to_jpeg(&gray, &mut dst, w, h, PixelFormat::Grayscale, opts).is_ok());

    let yuv = vec![128u8; 16 * 8 * 2];
    assert!(encode_frame_to_jpeg(&yuv, &mut dst, w, h, PixelFormat::Yuv422, opts).is_ok());

    // JPEG passthrough returns exact validated payload.
    let mut raw_jpeg = vec![0u8; 8192];
    let raw_len = encode_rgb888_to_jpeg(&rgb, &mut raw_jpeg, w, h, 80).expect("seed jpeg");
    let mut cb_out = Vec::new();
    let pass_len = encode_frame_to_jpeg_cb(
        &raw_jpeg[..raw_len],
        w,
        h,
        PixelFormat::Jpeg,
        opts,
        |chunk| {
            cb_out.extend_from_slice(chunk);
            Ok(())
        },
    )
    .expect("jpeg passthrough cb");
    assert_eq!(pass_len, raw_len);
    assert_eq!(&cb_out[..], &raw_jpeg[..raw_len]);

    assert_eq!(
        encode_frame_to_jpeg(&rgb, &mut dst, w, h, PixelFormat::Raw, opts),
        Err(CameraError::NotSupported)
    );
}

#[test]
fn test_frame_to_rgb888_rgb_and_bgr_orders() {
    use esp32_cam_conversions::{
        encode_rgb888_to_jpeg, frame_to_bmp_with_options, frame_to_rgb888,
        frame_to_rgb888_with_options, grayscale_to_rgb888, rgb565_to_rgb888, ColorOrder,
        Rgb565Order,
    };
    use esp32_cam_types::PixelFormat;

    let mut out_rgb = [0u8; 2 * 2 * 3];
    let mut out_bgr = [0u8; 2 * 2 * 3];
    let rgb565_be = [0xF8u8, 0x00, 0x00, 0x1F, 0x07, 0xE0, 0xFF, 0xFF];
    assert_eq!(
        rgb565_to_rgb888(&rgb565_be, &mut out_rgb, 2, 2, Rgb565Order::BigEndian),
        Ok(12)
    );
    assert_eq!(&out_rgb[0..3], &[255, 0, 0]);
    assert_eq!(&out_rgb[3..6], &[0, 0, 255]);

    assert_eq!(
        frame_to_rgb888_with_options(
            &rgb565_be,
            &mut out_bgr,
            2,
            2,
            PixelFormat::Rgb565,
            Rgb565Order::BigEndian,
            ColorOrder::Bgr,
        ),
        Ok(12)
    );
    assert_eq!(&out_bgr[0..3], &[0, 0, 255]); // red pixel in BGR order
    assert_eq!(&out_bgr[3..6], &[255, 0, 0]); // blue pixel in BGR order

    let gray = [10u8, 20, 30, 40];
    assert_eq!(grayscale_to_rgb888(&gray, &mut out_rgb, 2, 2), Ok(12));
    assert_eq!(&out_rgb[0..6], &[10, 10, 10, 20, 20, 20]);

    let yuv = [128u8, 128, 128, 128, 128, 128, 128, 128];
    assert_eq!(
        frame_to_rgb888(&yuv, &mut out_rgb, 2, 2, PixelFormat::Yuv422),
        Ok(12)
    );

    let mut jpeg = vec![0u8; 4096];
    let jlen = encode_rgb888_to_jpeg(&out_rgb, &mut jpeg, 2, 2, 80).expect("seed jpeg");
    assert_eq!(
        frame_to_rgb888(&jpeg[..jlen], &mut out_rgb, 2, 2, PixelFormat::Jpeg),
        Ok(12)
    );

    // BGR input passed to frame_to_bmp_with_options writes BGR bytes directly to BMP payload.
    let mut bmp_dst = vec![0u8; 256];
    let bgr_in = [
        0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC,
    ];
    let blen = frame_to_bmp_with_options(
        &bgr_in,
        &mut bmp_dst,
        2,
        2,
        PixelFormat::Rgb888,
        Rgb565Order::BigEndian,
        ColorOrder::Bgr,
    )
    .expect("bgr bmp");
    assert!(blen >= 54 + 16);
    assert_eq!(&bmp_dst[54..60], &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
}

const FIXTURE_LIBJPEG_ODD: &[u8] = include_bytes!("fixtures/libjpeg_odd_227x149.jpg");
const FIXTURE_TEST_INSIDE: &[u8] = include_bytes!("fixtures/esp32_cam_test_inside_qvga.jpg");
const FIXTURE_OUTSIDE_480X320: &[u8] =
    include_bytes!("fixtures/esp32_cam_test_outside_480x320.jpg");

fn downsample_rgb888_box(
    src: &[u8],
    src_w: usize,
    src_h: usize,
    scale: esp32_cam_conversions::JpegScale,
) -> Vec<u8> {
    let shift = scale.shift() as usize;
    let step = 1usize << shift;
    let out_w = src_w.div_ceil(step);
    let out_h = src_h.div_ceil(step);
    let mut out = vec![0u8; out_w * out_h * 3];
    for sy in 0..out_h {
        let y0 = sy * step;
        let y1 = (y0 + step).min(src_h);
        for sx in 0..out_w {
            let x0 = sx * step;
            let x1 = (x0 + step).min(src_w);
            let mut sum = [0u64; 3];
            let mut count = 0u64;
            for y in y0..y1 {
                for x in x0..x1 {
                    let idx = (y * src_w + x) * 3;
                    sum[0] += u64::from(src[idx]);
                    sum[1] += u64::from(src[idx + 1]);
                    sum[2] += u64::from(src[idx + 2]);
                    count += 1;
                }
            }
            let dst_idx = (sy * out_w + sx) * 3;
            out[dst_idx] = (sum[0] / count) as u8;
            out[dst_idx + 1] = (sum[1] / count) as u8;
            out[dst_idx + 2] = (sum[2] / count) as u8;
        }
    }
    out
}

fn compute_psnr_db(a: &[u8], b: &[u8]) -> f64 {
    assert_eq!(a.len(), b.len());
    let mse = a
        .iter()
        .zip(b.iter())
        .map(|(&x, &y)| {
            let d = f64::from(x) - f64::from(y);
            d * d
        })
        .sum::<f64>()
        / (a.len() as f64);
    if mse == 0.0 {
        return 99.0;
    }
    10.0 * ((255.0 * 255.0) / mse).log10()
}

#[test]
fn test_jpeg_scaled_decode_all_fixtures_all_scales() {
    use esp32_cam_conversions::{
        decode_jpeg_to_rgb565_scaled, decode_jpeg_to_rgb888, decode_jpeg_to_rgb888_scaled,
        JpegScale, Rgb565Order,
    };

    let fixtures: [(&str, &[u8], u16, u16); 3] = [
        ("227x149", FIXTURE_LIBJPEG_ODD, 227, 149),
        ("320x240", FIXTURE_TEST_INSIDE, 320, 240),
        ("480x320", FIXTURE_OUTSIDE_480X320, 480, 320),
    ];
    let scales = [
        JpegScale::None,
        JpegScale::Half,
        JpegScale::Quarter,
        JpegScale::Eighth,
    ];

    assert_eq!(JpegScale::Half.scaled_dims(227, 149), (114, 75));
    assert_eq!(JpegScale::Quarter.scaled_dims(227, 149), (57, 38));
    assert_eq!(JpegScale::Eighth.scaled_dims(227, 149), (29, 19));

    for (name, bytes, w, h) in fixtures {
        let mut ref_rgb = vec![0u8; usize::from(w) * usize::from(h) * 3];
        decode_jpeg_to_rgb888(bytes, &mut ref_rgb).expect("decode 1:1 reference");

        for scale in scales {
            let (ew, eh) = scale.scaled_dims(w, h);
            let rgb_bytes = usize::from(ew) * usize::from(eh) * 3;
            let mut rgb_out = vec![0u8; rgb_bytes];
            let (ow, oh, written) =
                decode_jpeg_to_rgb888_scaled(bytes, &mut rgb_out, scale).expect("scaled rgb888");
            assert_eq!((ow, oh, written), (ew, eh, rgb_bytes), "{name} {scale:?}");

            let ref_down = downsample_rgb888_box(&ref_rgb, usize::from(w), usize::from(h), scale);
            let psnr = compute_psnr_db(&rgb_out, &ref_down);
            assert!(
                psnr > 24.0,
                "{name} {scale:?}: expected PSNR > 24 dB, got {psnr:.2} dB"
            );

            let rgb565_bytes = usize::from(ew) * usize::from(eh) * 2;
            let mut be_out = vec![0u8; rgb565_bytes];
            let mut le_out = vec![0u8; rgb565_bytes];
            let res_be =
                decode_jpeg_to_rgb565_scaled(bytes, &mut be_out, scale, Rgb565Order::BigEndian)
                    .expect("scaled rgb565 BE");
            let res_le =
                decode_jpeg_to_rgb565_scaled(bytes, &mut le_out, scale, Rgb565Order::LittleEndian)
                    .expect("scaled rgb565 LE");
            assert_eq!(res_be, (ew, eh, rgb565_bytes));
            assert_eq!(res_le, (ew, eh, rgb565_bytes));
            for (b, l) in be_out
                .as_chunks::<2>()
                .0
                .iter()
                .zip(le_out.as_chunks::<2>().0.iter())
            {
                assert_eq!([b[0], b[1]], [l[1], l[0]], "BE/LE swap mismatch");
            }
        }
    }
}

#[test]
fn test_jpeg_scaled_decode_bounded_buffer_rejects_short_dst() {
    use esp32_cam_conversions::{
        decode_jpeg_to_rgb565_scaled, decode_jpeg_to_rgb888_scaled, JpegScale, Rgb565Order,
    };
    use esp32_cam_types::CameraError;

    for scale in [
        JpegScale::None,
        JpegScale::Half,
        JpegScale::Quarter,
        JpegScale::Eighth,
    ] {
        let (ew, eh) = scale.scaled_dims(227, 149);
        let req_rgb888 = usize::from(ew) * usize::from(eh) * 3;
        let mut short_rgb888 = vec![0u8; req_rgb888 - 1];
        assert_eq!(
            decode_jpeg_to_rgb888_scaled(FIXTURE_LIBJPEG_ODD, &mut short_rgb888, scale),
            Err(CameraError::BufferTooSmall)
        );

        let req_rgb565 = usize::from(ew) * usize::from(eh) * 2;
        let mut short_rgb565 = vec![0u8; req_rgb565 - 1];
        assert_eq!(
            decode_jpeg_to_rgb565_scaled(
                FIXTURE_LIBJPEG_ODD,
                &mut short_rgb565,
                scale,
                Rgb565Order::BigEndian
            ),
            Err(CameraError::BufferTooSmall)
        );
    }
}

#[test]
fn test_odd_width_yuv422_conversions_match_c_tail_v128() {
    use esp32_cam_conversions::{
        decode_jpeg_to_rgb888, encode_frame_to_jpeg, encode_yuv422_to_jpeg,
        encode_yuv422_to_jpeg_cb, encode_yuv422_to_jpeg_subsampled,
        encode_yuv422_to_jpeg_with_range, frame_to_bmp, frame_to_rgb888, parse_jpeg_dimensions,
        rgb2yuv_with_range, rgb565_to_yuv422, rgb565_to_yuv422_with_range, unpack_rgb565_be_full,
        validate_jpeg_frame, yuv2rgb, yuv2rgb_with_range, yuv422_to_bmp, yuv422_to_grayscale,
        yuv422_to_rgb565, yuv422_to_rgb565_with_range, yuv422_to_rgb888,
        yuv422_to_rgb888_with_range, JpegEncodeOptions, PixelFormat, Subsampling, YuvRange,
        BMP_HEADER_LEN,
    };

    for width in [1u16, 3, 15, 227] {
        for height in [1u16, 5] {
            let w = usize::from(width);
            let h = usize::from(height);
            let mut yuv = vec![0u8; w * h * 2];
            for row in 0..h {
                let row_off = row * w * 2;
                for pair in 0..(w / 2) {
                    let base = row_off + pair * 4;
                    yuv[base] = ((32 + row * 19 + pair * 11) % 200 + 20) as u8;
                    yuv[base + 1] = ((40 + row * 23 + pair * 7) % 180 + 30) as u8;
                    yuv[base + 2] = ((48 + row * 17 + pair * 13) % 200 + 20) as u8;
                    yuv[base + 3] = ((60 + row * 29 + pair * 5) % 180 + 30) as u8;
                }
                // Trailing odd pixel [y0, u] with distinct non-128 chroma.
                let tail_off = row_off + (w - 1) * 2;
                yuv[tail_off] = (50 + row * 31) as u8;
                yuv[tail_off + 1] = (200 - row * 17) as u8;
            }

            // 1. yuv422_to_bmp: 4-byte-padded rows, trailing pixel matches yuv2rgb(y0, u, 128).
            let row_bytes = w * 3;
            let row_stride = (row_bytes + 3) & !3;
            let expected_bmp_len = BMP_HEADER_LEN + row_stride * h;
            let mut bmp_dst = vec![0xEEu8; expected_bmp_len + 16];
            let bmp_len = yuv422_to_bmp(&yuv, &mut bmp_dst, width, height)
                .expect("odd-width yuv422_to_bmp should succeed");
            assert_eq!(bmp_len, expected_bmp_len);
            assert_eq!(&bmp_dst[0..2], b"BM");
            assert_eq!(
                i32::from_le_bytes([bmp_dst[18], bmp_dst[19], bmp_dst[20], bmp_dst[21]]),
                i32::from(width)
            );
            assert_eq!(
                i32::from_le_bytes([bmp_dst[22], bmp_dst[23], bmp_dst[24], bmp_dst[25]]),
                -i32::from(height)
            );
            for row in 0..h {
                let bmp_row = &bmp_dst[BMP_HEADER_LEN + row * row_stride..][..row_stride];
                let tail_off = row * w * 2 + (w - 1) * 2;
                let (tr, tg, tb) = yuv2rgb(yuv[tail_off], yuv[tail_off + 1], 128);
                assert_eq!(
                    &bmp_row[row_bytes - 3..row_bytes],
                    &[tb, tg, tr],
                    "BMP odd tail mismatch at {width}x{height} row {row}"
                );
                assert!(
                    bmp_row[row_bytes..].iter().all(|&pad| pad == 0),
                    "BMP row padding must be zeroed at {width}x{height} row {row}"
                );
            }
            assert!(bmp_dst[expected_bmp_len..].iter().all(|&b| b == 0xEE));

            let mut frame_bmp = vec![0u8; expected_bmp_len];
            assert_eq!(
                frame_to_bmp(&yuv, &mut frame_bmp, width, height, PixelFormat::Yuv422),
                Ok(expected_bmp_len)
            );
            assert_eq!(&frame_bmp[..], &bmp_dst[..expected_bmp_len]);

            // 2. yuv422_to_rgb888 (Bt601Limited and Full) + frame_to_rgb888.
            let mut rgb888 = vec![0u8; w * h * 3];
            assert_eq!(
                yuv422_to_rgb888(&yuv, &mut rgb888, width, height),
                Ok(w * h * 3)
            );
            for row in 0..h {
                let tail_src = row * w * 2 + (w - 1) * 2;
                let tail_dst = (row * w + (w - 1)) * 3;
                let (tr, tg, tb) = yuv2rgb(yuv[tail_src], yuv[tail_src + 1], 128);
                assert_eq!(&rgb888[tail_dst..tail_dst + 3], &[tr, tg, tb]);
            }
            let mut frame_rgb = vec![0u8; w * h * 3];
            assert_eq!(
                frame_to_rgb888(&yuv, &mut frame_rgb, width, height, PixelFormat::Yuv422),
                Ok(w * h * 3)
            );
            assert_eq!(frame_rgb, rgb888);

            let mut rgb888_full = vec![0u8; w * h * 3];
            assert_eq!(
                yuv422_to_rgb888_with_range(&yuv, &mut rgb888_full, width, height, YuvRange::Full),
                Ok(w * h * 3)
            );
            for row in 0..h {
                let tail_src = row * w * 2 + (w - 1) * 2;
                let tail_dst = (row * w + (w - 1)) * 3;
                let (tr, tg, tb) =
                    yuv2rgb_with_range(yuv[tail_src], yuv[tail_src + 1], 128, YuvRange::Full);
                assert_eq!(&rgb888_full[tail_dst..tail_dst + 3], &[tr, tg, tb]);
            }

            // 3. yuv422_to_rgb565 (BE, LE, Full).
            let mut rgb565_be = vec![0u8; w * h * 2];
            let mut rgb565_le = vec![0u8; w * h * 2];
            let mut rgb565_full = vec![0u8; w * h * 2];
            assert_eq!(
                yuv422_to_rgb565(&yuv, &mut rgb565_be, width, height, false),
                Ok(w * h * 2)
            );
            assert_eq!(
                yuv422_to_rgb565(&yuv, &mut rgb565_le, width, height, true),
                Ok(w * h * 2)
            );
            assert_eq!(
                yuv422_to_rgb565_with_range(
                    &yuv,
                    &mut rgb565_full,
                    width,
                    height,
                    false,
                    YuvRange::Full
                ),
                Ok(w * h * 2)
            );
            for px in 0..(w * h) {
                assert_eq!(rgb565_be[px * 2], rgb565_le[px * 2 + 1]);
                assert_eq!(rgb565_be[px * 2 + 1], rgb565_le[px * 2]);
            }

            // 4. yuv422_to_grayscale.
            let mut gray = vec![0u8; w * h];
            assert_eq!(
                yuv422_to_grayscale(&yuv, width, height, &mut gray),
                Ok(w * h)
            );
            for row in 0..h {
                let tail_src = row * w * 2 + (w - 1) * 2;
                assert_eq!(gray[row * w + (w - 1)], yuv[tail_src]);
            }

            // 5. rgb565_to_yuv422 (Bt601Limited and Full) writes [y0, u] tail.
            let mut yuv_from_565 = vec![0u8; w * h * 2];
            assert_eq!(
                rgb565_to_yuv422(&rgb565_be, &mut yuv_from_565, width, height),
                Ok(w * h * 2)
            );
            for row in 0..h {
                let tail_off = row * w * 2 + (w - 1) * 2;
                let (r, g, b) = unpack_rgb565_be_full(rgb565_be[tail_off], rgb565_be[tail_off + 1]);
                let (exp_y, exp_u, _) = rgb2yuv_with_range(r, g, b, YuvRange::Bt601Limited);
                assert_eq!(
                    &yuv_from_565[tail_off..tail_off + 2],
                    &[exp_y, exp_u],
                    "rgb565_to_yuv422 tail mismatch at {width}x{height} row {row}"
                );
            }
            let mut yuv_from_565_full = vec![0u8; w * h * 2];
            assert_eq!(
                rgb565_to_yuv422_with_range(
                    &rgb565_be,
                    &mut yuv_from_565_full,
                    width,
                    height,
                    YuvRange::Full
                ),
                Ok(w * h * 2)
            );

            // 6. JPEG encoders: default, H1V1, H2V1, H2V2, Bt601Limited, _cb, and frame dispatch.
            let mut jpeg_dst = vec![0u8; 65_536];
            let mut dec_rgb = vec![0u8; w * h * 3];

            let def_len = encode_yuv422_to_jpeg(&yuv, &mut jpeg_dst, width, height, 85)
                .expect("odd-width encode_yuv422_to_jpeg should succeed");
            assert_eq!(
                validate_jpeg_frame(&jpeg_dst[..def_len]),
                Some((width, height))
            );
            assert_eq!(
                decode_jpeg_to_rgb888(&jpeg_dst[..def_len], &mut dec_rgb),
                Ok(w * h * 3)
            );

            for subsampling in [Subsampling::H1V1, Subsampling::H2V1, Subsampling::H2V2] {
                let sub_len = encode_yuv422_to_jpeg_subsampled(
                    &yuv,
                    &mut jpeg_dst,
                    width,
                    height,
                    85,
                    subsampling,
                )
                .expect("odd-width subsampled JPEG encode should succeed");
                assert_eq!(
                    parse_jpeg_dimensions(&jpeg_dst[..sub_len]),
                    Some((width, height))
                );
                assert_eq!(
                    decode_jpeg_to_rgb888(&jpeg_dst[..sub_len], &mut dec_rgb),
                    Ok(w * h * 3)
                );

                let lim_len = encode_yuv422_to_jpeg_with_range(
                    &yuv,
                    &mut jpeg_dst,
                    width,
                    height,
                    85,
                    subsampling,
                    YuvRange::Bt601Limited,
                )
                .expect("odd-width Bt601Limited JPEG encode should succeed");
                assert_eq!(
                    validate_jpeg_frame(&jpeg_dst[..lim_len]),
                    Some((width, height))
                );
                assert_eq!(
                    decode_jpeg_to_rgb888(&jpeg_dst[..lim_len], &mut dec_rgb),
                    Ok(w * h * 3)
                );

                let mut cb_bytes = Vec::new();
                let cb_len = encode_yuv422_to_jpeg_cb(
                    &yuv,
                    width,
                    height,
                    85,
                    subsampling,
                    YuvRange::Bt601Limited,
                    |chunk| {
                        cb_bytes.extend_from_slice(chunk);
                        Ok(())
                    },
                )
                .expect("odd-width callback JPEG encode should succeed");
                assert_eq!(cb_len, lim_len);
                assert_eq!(&cb_bytes[..], &jpeg_dst[..lim_len]);
            }

            let frame_jlen = encode_frame_to_jpeg(
                &yuv,
                &mut jpeg_dst,
                width,
                height,
                PixelFormat::Yuv422,
                JpegEncodeOptions::default(),
            )
            .expect("odd-width encode_frame_to_jpeg(Yuv422) should succeed");
            assert_eq!(
                validate_jpeg_frame(&jpeg_dst[..frame_jlen]),
                Some((width, height))
            );
        }
    }
}

#[test]
fn test_odd_width_yuv422_rejects_short_source_by_one_byte() {
    use esp32_cam_conversions::{
        encode_frame_to_jpeg, encode_yuv422_to_jpeg, encode_yuv422_to_jpeg_cb,
        encode_yuv422_to_jpeg_subsampled, encode_yuv422_to_jpeg_with_range, frame_to_bmp,
        frame_to_rgb888, rgb565_to_yuv422, rgb565_to_yuv422_with_range, yuv422_to_bmp,
        yuv422_to_grayscale, yuv422_to_rgb565, yuv422_to_rgb565_with_range, yuv422_to_rgb888,
        yuv422_to_rgb888_with_range, yuv422_to_yuv420, JpegEncodeOptions, PixelFormat, Subsampling,
        YuvRange,
    };
    use esp32_cam_types::CameraError;

    let (width, height) = (3u16, 2u16);
    let full_len = usize::from(width) * usize::from(height) * 2;
    let full_src = vec![128u8; full_len];
    let short_src = &full_src[..full_len - 1];

    let mut dst = vec![0u8; 4096];

    // Confirm full odd-width input succeeds so rejection below is strictly due to short src.
    assert!(yuv422_to_bmp(&full_src, &mut dst, width, height).is_ok());

    // Crate-wide contract: undersized source slices return CameraError::InvalidArg.
    assert_eq!(
        yuv422_to_bmp(short_src, &mut dst, width, height),
        Err(CameraError::InvalidArg)
    );
    assert_eq!(
        frame_to_bmp(short_src, &mut dst, width, height, PixelFormat::Yuv422),
        Err(CameraError::InvalidArg)
    );
    assert_eq!(
        yuv422_to_rgb888(short_src, &mut dst, width, height),
        Err(CameraError::InvalidArg)
    );
    assert_eq!(
        yuv422_to_rgb888_with_range(short_src, &mut dst, width, height, YuvRange::Full),
        Err(CameraError::InvalidArg)
    );
    assert_eq!(
        frame_to_rgb888(short_src, &mut dst, width, height, PixelFormat::Yuv422),
        Err(CameraError::InvalidArg)
    );
    assert_eq!(
        yuv422_to_rgb565(short_src, &mut dst, width, height, false),
        Err(CameraError::InvalidArg)
    );
    assert_eq!(
        yuv422_to_rgb565_with_range(short_src, &mut dst, width, height, true, YuvRange::Full),
        Err(CameraError::InvalidArg)
    );
    assert_eq!(
        yuv422_to_grayscale(short_src, width, height, &mut dst),
        Err(CameraError::InvalidArg)
    );
    assert_eq!(
        rgb565_to_yuv422(short_src, &mut dst, width, height),
        Err(CameraError::InvalidArg)
    );
    assert_eq!(
        rgb565_to_yuv422_with_range(short_src, &mut dst, width, height, YuvRange::Full),
        Err(CameraError::InvalidArg)
    );
    assert_eq!(
        encode_yuv422_to_jpeg(short_src, &mut dst, width, height, 85),
        Err(CameraError::InvalidArg)
    );
    for subsampling in [Subsampling::H1V1, Subsampling::H2V1, Subsampling::H2V2] {
        assert_eq!(
            encode_yuv422_to_jpeg_subsampled(short_src, &mut dst, width, height, 85, subsampling),
            Err(CameraError::InvalidArg)
        );
        assert_eq!(
            encode_yuv422_to_jpeg_with_range(
                short_src,
                &mut dst,
                width,
                height,
                85,
                subsampling,
                YuvRange::Bt601Limited,
            ),
            Err(CameraError::InvalidArg)
        );
        assert_eq!(
            encode_yuv422_to_jpeg_cb(
                short_src,
                width,
                height,
                85,
                subsampling,
                YuvRange::Full,
                |_| Ok(()),
            ),
            Err(CameraError::InvalidArg)
        );
    }
    assert_eq!(
        encode_frame_to_jpeg(
            short_src,
            &mut dst,
            width,
            height,
            PixelFormat::Yuv422,
            JpegEncodeOptions::default(),
        ),
        Err(CameraError::InvalidArg)
    );

    // yuv422_to_yuv420 must still reject odd width and odd height.
    assert_eq!(
        yuv422_to_yuv420(&full_src, &mut dst, 3, 2),
        Err(CameraError::InvalidArg)
    );
    assert_eq!(
        yuv422_to_yuv420(&full_src, &mut dst, 2, 3),
        Err(CameraError::InvalidArg)
    );
}
