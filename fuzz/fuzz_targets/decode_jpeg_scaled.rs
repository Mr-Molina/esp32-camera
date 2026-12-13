//! Fuzz target for scaled baseline JPEG decoding (`JpegScale::{None, Half, Quarter, Eighth}`).
//!
//! Guards output allocation to `MAX_FUZZ_DIM x MAX_FUZZ_DIM` so malformed `SOF0`
//! headers exercise header/overflow paths without OOM-killing libFuzzer.

#![no_main]

use esp32_cam_conversions::{
    decode_jpeg_to_rgb565_scaled, decode_jpeg_to_rgb888_scaled, parse_jpeg_dimensions, JpegScale,
    Rgb565Order,
};
use libfuzzer_sys::fuzz_target;

const MAX_FUZZ_DIM: u16 = 256;
const SCRATCH_CAP: usize = 16 * 16 * 3;
const SCALES: [JpegScale; 4] = [
    JpegScale::None,
    JpegScale::Half,
    JpegScale::Quarter,
    JpegScale::Eighth,
];

fuzz_target!(|data: &[u8]| {
    match parse_jpeg_dimensions(data) {
        Some((width, height)) if width <= MAX_FUZZ_DIM && height <= MAX_FUZZ_DIM => {
            for scale in SCALES {
                let (ow, oh) = scale.scaled_dims(width, height);
                let pixels = usize::from(ow) * usize::from(oh);
                let mut rgb888 = vec![0u8; pixels * 3];
                if let Ok((dw, dh, written)) = decode_jpeg_to_rgb888_scaled(data, &mut rgb888, scale)
                {
                    assert_eq!((dw, dh, written), (ow, oh, pixels * 3));
                }

                let mut rgb565 = vec![0u8; pixels * 2];
                if let Ok((dw, dh, written)) = decode_jpeg_to_rgb565_scaled(
                    data,
                    &mut rgb565,
                    scale,
                    Rgb565Order::BigEndian,
                ) {
                    assert_eq!((dw, dh, written), (ow, oh, pixels * 2));
                }
            }
        }
        _ => {
            let mut scratch = [0u8; SCRATCH_CAP];
            for scale in SCALES {
                let _ = decode_jpeg_to_rgb888_scaled(data, &mut scratch, scale);
                let _ = decode_jpeg_to_rgb565_scaled(
                    data,
                    &mut scratch,
                    scale,
                    Rgb565Order::LittleEndian,
                );
            }
        }
    }
});
