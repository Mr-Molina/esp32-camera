//! Fuzz target for `esp32-cam-ll` split JPEG boundary handling, EOI tail
//! scanning, DMA filters, and `PolledJpegCapture` half-buffer drains.

#![no_main]

use esp32_cam_ll::{
    build_circular_ring, eoi_probe_window, filter_grayscale, filter_grayscale_highspeed,
    filter_jpeg, filter_yuyv, filter_yuyv_highspeed, find_jpeg_eoi_tail,
    find_jpeg_eoi_with_fallback, jpeg_eoi_tail_start, CaptureHooks, CaptureStep, DmaFilterKind,
    DmaStatus, DrainGate, Lldesc, PolledJpegCapture, I2S_IN_SUC_EOF_INT_BIT, JPEG_DMA_NODE_SIZE,
    JPEG_UNPACKED_HALF_BUFFER_SIZE,
};
use libfuzzer_sys::fuzz_target;

const HALF_COUNT: usize = 2;
const DESC_COUNT: usize = HALF_COUNT * 2;
const RING_DMA_BYTES: usize = DESC_COUNT * JPEG_DMA_NODE_SIZE;
const MAX_UNPACKED_RING_BYTES: usize = HALF_COUNT * JPEG_UNPACKED_HALF_BUFFER_SIZE;

struct MockDmaStatus {
    int_raw: u32,
    eof_addr: u32,
}

impl DmaStatus for MockDmaStatus {
    fn int_raw(&mut self) -> u32 {
        self.int_raw
    }

    fn clear_int(&mut self, mask: u32) {
        self.int_raw &= !mask;
    }

    fn eof_desc_addr(&mut self) -> u32 {
        self.eof_addr
    }
}

struct MockHooks;

impl CaptureHooks for MockHooks {
    fn idle(&mut self) {}

    fn now_us(&mut self) -> u64 {
        0
    }
}

fn check_eoi_scanners(data: &[u8]) {
    let last_chunk_len = if data.len() >= 2 {
        u16::from_le_bytes([data[0], data[1]]) as usize
    } else {
        data.len()
    };

    let tail_start = jpeg_eoi_tail_start(data.len(), last_chunk_len);
    assert!(tail_start <= data.len());
    let window = eoi_probe_window(last_chunk_len, data.len());
    assert!(window <= data.len());

    if let Some(off) = find_jpeg_eoi_tail(data, last_chunk_len) {
        assert!(off >= tail_start);
        assert!(off + 2 <= data.len());
        assert_eq!(&data[off..off + 2], &[0xFF, 0xD9]);
    }

    if let Some(end) = find_jpeg_eoi_with_fallback(data, last_chunk_len) {
        assert!(end >= 2 && end <= data.len());
        assert_eq!(&data[end - 2..end], &[0xFF, 0xD9]);
        if let Some(tail_off) = find_jpeg_eoi_tail(data, last_chunk_len) {
            assert_eq!(end, tail_off + 2);
        }
    } else {
        assert!(find_jpeg_eoi_tail(data, last_chunk_len).is_none());
    }
}

fn check_dma_filters(data: &[u8]) {
    let capped = &data[..data.len().min(512)];
    let mut dst = vec![0u8; capped.len()];
    assert!(filter_jpeg(&mut dst, capped) <= dst.len());
    assert!(filter_grayscale(&mut dst, capped) <= dst.len());
    assert!(filter_grayscale_highspeed(&mut dst, capped) <= dst.len());
    assert!(filter_yuyv(&mut dst, capped) <= dst.len());
    assert!(filter_yuyv_highspeed(&mut dst, capped) <= dst.len());
}

fn drive_polled_capture(payload: &[u8], shift: usize) {
    let mut descriptors = [Lldesc::EMPTY; DESC_COUNT];
    let mut dma_buf = vec![0u8; RING_DMA_BYTES];
    if build_circular_ring(&mut descriptors, &mut dma_buf, JPEG_DMA_NODE_SIZE).is_err() {
        return;
    }

    let start = shift.min(MAX_UNPACKED_RING_BYTES);
    let copy_len = payload.len().min(MAX_UNPACKED_RING_BYTES - start);
    for (i, &byte) in payload[..copy_len].iter().enumerate() {
        dma_buf[(start + i) * 4 + 2] = byte;
    }

    let Ok(mut cap) =
        PolledJpegCapture::new(HALF_COUNT, DmaFilterKind::Jpeg, DrainGate::OwnerWriteback)
    else {
        return;
    };

    let mut jpeg_out = vec![0u8; MAX_UNPACKED_RING_BYTES];
    let mut status = MockDmaStatus {
        int_raw: 0,
        eof_addr: 0,
    };
    let mut hooks = MockHooks;
    let mut vsync_calls = 0usize;
    let mut vsync_active = || {
        vsync_calls = vsync_calls.saturating_add(1);
        vsync_calls == 1
    };

    let check_complete = |len: usize, out: &[u8]| {
        assert!(len >= 4 && len <= out.len());
        assert_eq!(&out[..2], &[0xFF, 0xD8]);
        assert_eq!(&out[len - 2..len], &[0xFF, 0xD9]);
    };

    descriptors[1].set_owner(false);
    status.eof_addr = descriptors[1].link_addr_20bit();
    status.int_raw = I2S_IN_SUC_EOF_INT_BIT;
    match cap.poll(
        &mut descriptors,
        &mut dma_buf,
        &mut status,
        &mut jpeg_out,
        &mut vsync_active,
        &mut hooks,
    ) {
        CaptureStep::Complete(len) => {
            check_complete(len, &jpeg_out);
            return;
        }
        CaptureStep::Failed(_) => return,
        CaptureStep::FrameEnded => {
            if let Ok(len) = cap.finish(&mut descriptors, &mut dma_buf, &mut status, &mut jpeg_out)
            {
                check_complete(len, &jpeg_out);
            }
            return;
        }
        CaptureStep::Pending => {}
    }

    descriptors[3].set_owner(false);
    status.eof_addr = descriptors[3].link_addr_20bit();
    status.int_raw = I2S_IN_SUC_EOF_INT_BIT;
    match cap.poll(
        &mut descriptors,
        &mut dma_buf,
        &mut status,
        &mut jpeg_out,
        &mut vsync_active,
        &mut hooks,
    ) {
        CaptureStep::Complete(len) => {
            check_complete(len, &jpeg_out);
            return;
        }
        CaptureStep::Failed(_) => return,
        CaptureStep::Pending | CaptureStep::FrameEnded => {}
    }

    if let Ok(len) = cap.finish(&mut descriptors, &mut dma_buf, &mut status, &mut jpeg_out) {
        check_complete(len, &jpeg_out);
    }
}

fuzz_target!(|data: &[u8]| {
    check_eoi_scanners(data);
    check_dma_filters(data);

    let shift = if let Some(&selector) = data.first() {
        // Bias toward the 1024-byte half-buffer split boundary.
        match selector % 4 {
            0 => 0,
            1 => JPEG_UNPACKED_HALF_BUFFER_SIZE.saturating_sub(1),
            2 => JPEG_UNPACKED_HALF_BUFFER_SIZE.saturating_sub(2),
            _ => JPEG_UNPACKED_HALF_BUFFER_SIZE.saturating_sub(usize::from(selector)),
        }
    } else {
        0
    };
    let payload = if data.len() > 1 { &data[1..] } else { data };
    drive_polled_capture(payload, shift);
});
