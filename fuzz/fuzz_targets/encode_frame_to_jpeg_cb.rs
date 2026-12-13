//! Fuzz target for `encode_frame_to_jpeg_cb` across all pixel formats and
//! options, bounded to `MAX_FUZZ_DIM x MAX_FUZZ_DIM`.

#![no_main]

use esp32_cam_conversions::{
    encode_frame_to_jpeg_cb, ColorOrder, JpegEncodeOptions, PixelFormat, Rgb565Order, Subsampling,
    YuvRange,
};
use libfuzzer_sys::fuzz_target;

const MAX_FUZZ_DIM: u16 = 64;

fuzz_target!(|data: &[u8]| {
    if data.len() < 6 {
        return;
    }
    let width = u16::from(data[0] % (MAX_FUZZ_DIM as u8)) + 1;
    let height = u16::from(data[1] % (MAX_FUZZ_DIM as u8)) + 1;
    let quality = data[2];
    let fmt = match data[3] % 6 {
        0 => PixelFormat::Rgb888,
        1 => PixelFormat::Rgb565,
        2 => PixelFormat::Grayscale,
        3 => PixelFormat::Yuv422,
        4 => PixelFormat::Jpeg,
        _ => PixelFormat::Raw,
    };
    let flags = data[4];
    let opts = JpegEncodeOptions {
        quality,
        rgb565_order: if (flags & 1) == 0 {
            Rgb565Order::BigEndian
        } else {
            Rgb565Order::LittleEndian
        },
        rgb888_order: if (flags & 2) == 0 {
            ColorOrder::Rgb
        } else {
            ColorOrder::Bgr
        },
        subsampling: match (flags >> 2) & 3 {
            0 => Subsampling::H1V1,
            1 => Subsampling::H2V1,
            _ => Subsampling::H2V2,
        },
        yuv_range: if (flags & 16) == 0 {
            YuvRange::Full
        } else {
            YuvRange::Bt601Limited
        },
    };
    let payload = &data[5..];
    let mut total = 0usize;
    if let Ok(written) = encode_frame_to_jpeg_cb(payload, width, height, fmt, opts, |chunk| {
        total += chunk.len();
        Ok(())
    }) {
        assert_eq!(written, total);
    }
});
