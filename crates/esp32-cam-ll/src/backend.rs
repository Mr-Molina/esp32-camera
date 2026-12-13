//! Multi-SoC camera peripheral dispatch trait ([`CameraLlBackend`]) and static
//! zero-cost enum adapter ([`SocCameraBackend`]) covering ESP32, ESP32-S2,
//! ESP32-S3, and ESP32-S31.

#![forbid(unsafe_code)]

use esp32_cam_types::{CameraConvMode, CameraError, PixelFormat};

use crate::dma_filter::DmaFilterKind;
use crate::dma_ring::{calc_dma_sizes, DmaSizeConfig};
use crate::esp32_i2s::{CamPinConfig, Esp32I2sCamera};
use crate::esp32s2_i2s::Esp32S2I2sCamera;
use crate::esp32s31_lcd_cam::Esp32S31LcdCam;
use crate::esp32s3_lcd_cam::Esp32S3LcdCam;

#[inline]
fn ensure_ll(cond: bool, err: CameraError) -> Result<(), CameraError> {
    if cond {
        Ok(())
    } else {
        Err(err)
    }
}

/// Unified low-level camera backend contract implemented for all four
/// supported ESP32-family SoC peripherals.
pub trait CameraLlBackend {
    /// Routes camera signals through the SoC GPIO matrix.
    fn set_pin(&mut self, cfg: &CamPinConfig) -> Result<(), CameraError>;

    /// Initializes peripheral clocks, filters, and color conversion registers.
    fn configure(
        &mut self,
        xclk_freq_hz: u32,
        pixel_format: PixelFormat,
        conv_mode: CameraConvMode,
    ) -> Result<(), CameraError>;

    /// Configures sampling mode and returns `(in_bytes_per_pixel, fb_bytes_per_pixel)`.
    fn set_sample_mode(
        &mut self,
        pix_format: PixelFormat,
        xclk_freq_hz: u32,
        sensor_pid: u16,
    ) -> Result<(u8, u8), CameraError>;

    /// Computes DMA buffer geometry for `(width, height)`.
    fn dma_sizes(
        &self,
        pixel_format: PixelFormat,
        width: u16,
        height: u16,
        dma_buffer_size_max: usize,
    ) -> Result<DmaSizeConfig, CameraError>;

    /// Sets PSRAM direct-DMA mode on the backend.
    fn set_psram_mode(&mut self, enable: bool);

    /// Returns whether PSRAM direct-DMA mode is active.
    fn psram_mode(&self) -> bool;

    /// Returns the required DMA buffer alignment in bytes.
    fn dma_align(&self) -> u8;

    /// Enables or disables VSYNC interrupts.
    fn vsync_intr_enable(&mut self, en: bool);

    /// Starts host-simulated DMA capture (`Err(NotSupported)` on MCU targets
    /// where callers must supply a real DMA ring).
    fn start_simulated(&mut self, dma_cfg: &DmaSizeConfig) -> Result<(), CameraError>;

    /// Stops DMA capture.
    fn stop(&mut self) -> bool;

    /// Deinitializes the peripheral and detaches clocks/pins.
    fn deinit(&mut self) -> Result<(), CameraError>;

    /// Returns `true` while DMA capture is active.
    fn is_running(&self) -> bool;

    /// Unpacks or copies one DMA half-buffer into `dst`.
    fn unpack_dma_chunk(
        &self,
        dst: &mut [u8],
        src: &[u8],
        psram_mode: bool,
    ) -> Result<usize, CameraError>;
}

fn copy_raw_chunk(dst: &mut [u8], src: &[u8]) -> Result<usize, CameraError> {
    ensure_ll(dst.len() >= src.len(), CameraError::BufferTooSmall)?;
    ensure_ll(src.len() <= isize::MAX as usize, CameraError::InvalidArg)?;
    dst[..src.len()].copy_from_slice(src);
    Ok(src.len())
}

impl CameraLlBackend for Esp32I2sCamera {
    fn set_pin(&mut self, cfg: &CamPinConfig) -> Result<(), CameraError> {
        Esp32I2sCamera::set_pin(self, cfg)
    }

    fn configure(
        &mut self,
        _xclk_freq_hz: u32,
        _pixel_format: PixelFormat,
        _conv_mode: CameraConvMode,
    ) -> Result<(), CameraError> {
        Esp32I2sCamera::config(self)
    }

    fn set_sample_mode(
        &mut self,
        pix_format: PixelFormat,
        xclk_freq_hz: u32,
        sensor_pid: u16,
    ) -> Result<(u8, u8), CameraError> {
        let cfg = Esp32I2sCamera::set_sample_mode(self, pix_format, xclk_freq_hz, sensor_pid)?;
        Ok((cfg.in_bytes_per_pixel, cfg.fb_bytes_per_pixel))
    }

    fn dma_sizes(
        &self,
        pixel_format: PixelFormat,
        width: u16,
        height: u16,
        dma_buffer_size_max: usize,
    ) -> Result<DmaSizeConfig, CameraError> {
        ensure_ll(width > 0 && height > 0, CameraError::InvalidArg)?;
        ensure_ll(dma_buffer_size_max >= 64, CameraError::InvalidArg)?;
        let sample = self.sample_mode();
        calc_dma_sizes(
            pixel_format == PixelFormat::Jpeg,
            sample.sampling_mode,
            width,
            height,
            sample.in_bytes_per_pixel,
            dma_buffer_size_max,
        )
    }

    fn set_psram_mode(&mut self, _enable: bool) {}

    fn psram_mode(&self) -> bool {
        false
    }

    fn dma_align(&self) -> u8 {
        4
    }

    fn vsync_intr_enable(&mut self, en: bool) {
        Esp32I2sCamera::vsync_intr_enable(self, en);
    }

    fn start_simulated(&mut self, dma_cfg: &DmaSizeConfig) -> Result<(), CameraError> {
        // DEVIATION R8-8: Target arch #[cfg] guards simulated DMA start on host only. Approved by user on 2026-12-13.
        #[cfg(target_arch = "xtensa")]
        {
            // R7-7: Host-simulated DMA start is unavailable on MCU builds; parameter kept for trait signature.
            let _ = dma_cfg;
            Err(CameraError::NotSupported)
        }
        // DEVIATION R8-8: Target arch #[cfg] guards simulated DMA start on host only. Approved by user on 2026-12-13.
        #[cfg(not(target_arch = "xtensa"))]
        {
            if self.simulate_start(dma_cfg) {
                Ok(())
            } else {
                Err(CameraError::HardwareError)
            }
        }
    }

    fn stop(&mut self) -> bool {
        Esp32I2sCamera::stop(self)
    }

    fn deinit(&mut self) -> Result<(), CameraError> {
        Esp32I2sCamera::deinit(self)
    }

    fn is_running(&self) -> bool {
        Esp32I2sCamera::is_running(self)
    }

    fn unpack_dma_chunk(
        &self,
        dst: &mut [u8],
        src: &[u8],
        psram_mode: bool,
    ) -> Result<usize, CameraError> {
        if psram_mode {
            return copy_raw_chunk(dst, src);
        }
        let filter = self.filter();
        let expected_out = match filter {
            DmaFilterKind::Jpeg | DmaFilterKind::YuyvHighspeed => src.len() / 4,
            DmaFilterKind::Grayscale | DmaFilterKind::Yuyv => src.len() / 2,
            DmaFilterKind::GrayscaleHighspeed => src.len() / 8,
        };
        ensure_ll(
            expected_out > 0 || src.is_empty(),
            CameraError::CorruptedFrame,
        )?;
        ensure_ll(dst.len() >= expected_out, CameraError::BufferTooSmall)?;
        let unpacked = filter.apply(dst, src);
        ensure_ll(unpacked > 0 || src.is_empty(), CameraError::CorruptedFrame)?;
        Ok(unpacked)
    }
}

impl CameraLlBackend for Esp32S2I2sCamera {
    fn set_pin(&mut self, cfg: &CamPinConfig) -> Result<(), CameraError> {
        Esp32S2I2sCamera::set_pin(self, cfg)
    }

    fn configure(
        &mut self,
        _xclk_freq_hz: u32,
        _pixel_format: PixelFormat,
        _conv_mode: CameraConvMode,
    ) -> Result<(), CameraError> {
        Esp32S2I2sCamera::config(self)
    }

    fn set_sample_mode(
        &mut self,
        pix_format: PixelFormat,
        _xclk_freq_hz: u32,
        sensor_pid: u16,
    ) -> Result<(u8, u8), CameraError> {
        Esp32S2I2sCamera::set_sample_mode(self, pix_format, sensor_pid)
    }

    fn dma_sizes(
        &self,
        _pixel_format: PixelFormat,
        width: u16,
        height: u16,
        dma_buffer_size_max: usize,
    ) -> Result<DmaSizeConfig, CameraError> {
        let recv = usize::from(width) * usize::from(height);
        Esp32S2I2sCamera::dma_sizes(self, width, height, recv.max(1024), dma_buffer_size_max)
    }

    fn set_psram_mode(&mut self, enable: bool) {
        Esp32S2I2sCamera::set_psram_mode(self, enable);
    }

    fn psram_mode(&self) -> bool {
        Esp32S2I2sCamera::psram_mode(self)
    }

    fn dma_align(&self) -> u8 {
        Esp32S2I2sCamera::dma_align(self)
    }

    fn vsync_intr_enable(&mut self, en: bool) {
        Esp32S2I2sCamera::vsync_intr_enable(self, en);
    }

    fn start_simulated(&mut self, dma_cfg: &DmaSizeConfig) -> Result<(), CameraError> {
        // DEVIATION R8-8: Target arch #[cfg] guards host simulated DMA start. Approved by user on 2026-12-13.
        #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
        {
            // R7-7: Host-simulated DMA start is unavailable on MCU builds; parameter kept for trait signature.
            let _ = dma_cfg;
            Err(CameraError::NotSupported)
        }
        // DEVIATION R8-8: Target arch #[cfg] guards host simulated DMA start. Approved by user on 2026-12-13.
        #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
        {
            if self.start(dma_cfg, 0x3FFB_0000) {
                Ok(())
            } else {
                Err(CameraError::HardwareError)
            }
        }
    }

    fn stop(&mut self) -> bool {
        Esp32S2I2sCamera::stop(self)
    }

    fn deinit(&mut self) -> Result<(), CameraError> {
        Esp32S2I2sCamera::deinit(self)
    }

    fn is_running(&self) -> bool {
        Esp32S2I2sCamera::is_running(self)
    }

    fn unpack_dma_chunk(
        &self,
        dst: &mut [u8],
        src: &[u8],
        psram_mode: bool,
    ) -> Result<usize, CameraError> {
        if psram_mode {
            return copy_raw_chunk(dst, src);
        }
        ensure_ll(dst.len() >= src.len(), CameraError::BufferTooSmall)?;
        let n = self.memcpy(dst, src);
        ensure_ll(n > 0 || src.is_empty(), CameraError::CorruptedFrame)?;
        Ok(n)
    }
}

impl CameraLlBackend for Esp32S3LcdCam {
    fn set_pin(&mut self, cfg: &CamPinConfig) -> Result<(), CameraError> {
        Esp32S3LcdCam::set_pin(self, cfg)
    }

    fn configure(
        &mut self,
        xclk_freq_hz: u32,
        pixel_format: PixelFormat,
        conv_mode: CameraConvMode,
    ) -> Result<(), CameraError> {
        Esp32S3LcdCam::config(self, xclk_freq_hz, pixel_format, conv_mode)
    }

    fn set_sample_mode(
        &mut self,
        pix_format: PixelFormat,
        _xclk_freq_hz: u32,
        sensor_pid: u16,
    ) -> Result<(u8, u8), CameraError> {
        Esp32S3LcdCam::set_sample_mode(self, pix_format, sensor_pid)
    }

    fn dma_sizes(
        &self,
        _pixel_format: PixelFormat,
        width: u16,
        height: u16,
        dma_buffer_size_max: usize,
    ) -> Result<DmaSizeConfig, CameraError> {
        let recv = usize::from(width) * usize::from(height);
        Esp32S3LcdCam::dma_sizes(self, width, height, recv.max(1024), dma_buffer_size_max)
    }

    fn set_psram_mode(&mut self, enable: bool) {
        Esp32S3LcdCam::set_psram_mode(self, enable);
    }

    fn psram_mode(&self) -> bool {
        Esp32S3LcdCam::psram_mode(self)
    }

    fn dma_align(&self) -> u8 {
        Esp32S3LcdCam::dma_align(self)
    }

    fn vsync_intr_enable(&mut self, en: bool) {
        Esp32S3LcdCam::vsync_intr_enable(self, en);
    }

    fn start_simulated(&mut self, dma_cfg: &DmaSizeConfig) -> Result<(), CameraError> {
        // DEVIATION R8-8: Target arch #[cfg] guards host simulated DMA start. Approved by user on 2026-12-13.
        #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
        {
            // R7-7: Host-simulated DMA start is unavailable on MCU builds; parameter kept for trait signature.
            let _ = dma_cfg;
            Err(CameraError::NotSupported)
        }
        // DEVIATION R8-8: Target arch #[cfg] guards host simulated DMA start. Approved by user on 2026-12-13.
        #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
        {
            if self.start(dma_cfg, 0x3FC8_0000) {
                Ok(())
            } else {
                Err(CameraError::HardwareError)
            }
        }
    }

    fn stop(&mut self) -> bool {
        Esp32S3LcdCam::stop(self)
    }

    fn deinit(&mut self) -> Result<(), CameraError> {
        Esp32S3LcdCam::deinit(self)
    }

    fn is_running(&self) -> bool {
        Esp32S3LcdCam::is_running(self)
    }

    fn unpack_dma_chunk(
        &self,
        dst: &mut [u8],
        src: &[u8],
        _psram_mode: bool,
    ) -> Result<usize, CameraError> {
        copy_raw_chunk(dst, src)
    }
}

impl CameraLlBackend for Esp32S31LcdCam {
    fn set_pin(&mut self, cfg: &CamPinConfig) -> Result<(), CameraError> {
        Esp32S31LcdCam::set_pin(self, cfg)
    }

    fn configure(
        &mut self,
        xclk_freq_hz: u32,
        pixel_format: PixelFormat,
        conv_mode: CameraConvMode,
    ) -> Result<(), CameraError> {
        Esp32S31LcdCam::config(self, xclk_freq_hz, pixel_format, conv_mode)
    }

    fn set_sample_mode(
        &mut self,
        pix_format: PixelFormat,
        _xclk_freq_hz: u32,
        sensor_pid: u16,
    ) -> Result<(u8, u8), CameraError> {
        Esp32S31LcdCam::set_sample_mode(self, pix_format, sensor_pid)
    }

    fn dma_sizes(
        &self,
        _pixel_format: PixelFormat,
        width: u16,
        height: u16,
        dma_buffer_size_max: usize,
    ) -> Result<DmaSizeConfig, CameraError> {
        let recv = usize::from(width) * usize::from(height);
        Esp32S31LcdCam::dma_sizes(self, width, height, recv.max(1024), dma_buffer_size_max)
    }

    fn set_psram_mode(&mut self, enable: bool) {
        Esp32S31LcdCam::set_psram_mode(self, enable);
    }

    fn psram_mode(&self) -> bool {
        Esp32S31LcdCam::psram_mode(self)
    }

    fn dma_align(&self) -> u8 {
        Esp32S31LcdCam::dma_align(self)
    }

    fn vsync_intr_enable(&mut self, en: bool) {
        Esp32S31LcdCam::vsync_intr_enable(self, en);
    }

    fn start_simulated(&mut self, dma_cfg: &DmaSizeConfig) -> Result<(), CameraError> {
        // DEVIATION R8-8: Target arch #[cfg] guards host simulated DMA start. Approved by user on 2026-12-13.
        #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
        {
            // R7-7: Host-simulated DMA start is unavailable on MCU builds; parameter kept for trait signature.
            let _ = dma_cfg;
            Err(CameraError::NotSupported)
        }
        // DEVIATION R8-8: Target arch #[cfg] guards host simulated DMA start. Approved by user on 2026-12-13.
        #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
        {
            if self.start(dma_cfg, 0x4800_1000) {
                Ok(())
            } else {
                Err(CameraError::HardwareError)
            }
        }
    }

    fn stop(&mut self) -> bool {
        Esp32S31LcdCam::stop(self)
    }

    fn deinit(&mut self) -> Result<(), CameraError> {
        Esp32S31LcdCam::deinit(self)
    }

    fn is_running(&self) -> bool {
        Esp32S31LcdCam::is_running(self)
    }

    fn unpack_dma_chunk(
        &self,
        dst: &mut [u8],
        src: &[u8],
        psram_mode: bool,
    ) -> Result<usize, CameraError> {
        if psram_mode {
            return copy_raw_chunk(dst, src);
        }
        ensure_ll(dst.len() >= src.len(), CameraError::BufferTooSmall)?;
        let n = self.memcpy(dst, src);
        ensure_ll(n > 0 || src.is_empty(), CameraError::CorruptedFrame)?;
        Ok(n)
    }
}

/// Static enum dispatch across all four supported ESP32-family camera backends.
#[derive(Debug)]
pub enum SocCameraBackend {
    Esp32(Esp32I2sCamera),
    Esp32S2(Esp32S2I2sCamera),
    Esp32S3(Esp32S3LcdCam),
    Esp32S31(Esp32S31LcdCam),
}

impl SocCameraBackend {
    /// Returns a shared reference to the inner [`Esp32I2sCamera`] if this
    /// backend targets original ESP32.
    #[inline]
    pub const fn as_esp32(&self) -> Option<&Esp32I2sCamera> {
        match self {
            Self::Esp32(cam) => Some(cam),
            _ => None,
        }
    }

    /// Returns a mutable reference to the inner [`Esp32I2sCamera`] if this
    /// backend targets original ESP32.
    #[inline]
    pub fn as_esp32_mut(&mut self) -> Option<&mut Esp32I2sCamera> {
        match self {
            Self::Esp32(cam) => Some(cam),
            _ => None,
        }
    }
}

impl CameraLlBackend for SocCameraBackend {
    fn set_pin(&mut self, cfg: &CamPinConfig) -> Result<(), CameraError> {
        match self {
            Self::Esp32(b) => b.set_pin(cfg),
            Self::Esp32S2(b) => b.set_pin(cfg),
            Self::Esp32S3(b) => b.set_pin(cfg),
            Self::Esp32S31(b) => b.set_pin(cfg),
        }
    }

    fn configure(
        &mut self,
        xclk_freq_hz: u32,
        pixel_format: PixelFormat,
        conv_mode: CameraConvMode,
    ) -> Result<(), CameraError> {
        match self {
            Self::Esp32(b) => b.configure(xclk_freq_hz, pixel_format, conv_mode),
            Self::Esp32S2(b) => b.configure(xclk_freq_hz, pixel_format, conv_mode),
            Self::Esp32S3(b) => b.configure(xclk_freq_hz, pixel_format, conv_mode),
            Self::Esp32S31(b) => b.configure(xclk_freq_hz, pixel_format, conv_mode),
        }
    }

    fn set_sample_mode(
        &mut self,
        pix_format: PixelFormat,
        xclk_freq_hz: u32,
        sensor_pid: u16,
    ) -> Result<(u8, u8), CameraError> {
        match self {
            Self::Esp32(b) => {
                CameraLlBackend::set_sample_mode(b, pix_format, xclk_freq_hz, sensor_pid)
            }
            Self::Esp32S2(b) => {
                CameraLlBackend::set_sample_mode(b, pix_format, xclk_freq_hz, sensor_pid)
            }
            Self::Esp32S3(b) => {
                CameraLlBackend::set_sample_mode(b, pix_format, xclk_freq_hz, sensor_pid)
            }
            Self::Esp32S31(b) => {
                CameraLlBackend::set_sample_mode(b, pix_format, xclk_freq_hz, sensor_pid)
            }
        }
    }

    fn dma_sizes(
        &self,
        pixel_format: PixelFormat,
        width: u16,
        height: u16,
        dma_buffer_size_max: usize,
    ) -> Result<DmaSizeConfig, CameraError> {
        match self {
            Self::Esp32(b) => {
                CameraLlBackend::dma_sizes(b, pixel_format, width, height, dma_buffer_size_max)
            }
            Self::Esp32S2(b) => {
                CameraLlBackend::dma_sizes(b, pixel_format, width, height, dma_buffer_size_max)
            }
            Self::Esp32S3(b) => {
                CameraLlBackend::dma_sizes(b, pixel_format, width, height, dma_buffer_size_max)
            }
            Self::Esp32S31(b) => {
                CameraLlBackend::dma_sizes(b, pixel_format, width, height, dma_buffer_size_max)
            }
        }
    }

    fn set_psram_mode(&mut self, enable: bool) {
        match self {
            Self::Esp32(b) => CameraLlBackend::set_psram_mode(b, enable),
            Self::Esp32S2(b) => CameraLlBackend::set_psram_mode(b, enable),
            Self::Esp32S3(b) => CameraLlBackend::set_psram_mode(b, enable),
            Self::Esp32S31(b) => CameraLlBackend::set_psram_mode(b, enable),
        }
    }

    fn psram_mode(&self) -> bool {
        match self {
            Self::Esp32(b) => CameraLlBackend::psram_mode(b),
            Self::Esp32S2(b) => CameraLlBackend::psram_mode(b),
            Self::Esp32S3(b) => CameraLlBackend::psram_mode(b),
            Self::Esp32S31(b) => CameraLlBackend::psram_mode(b),
        }
    }

    fn dma_align(&self) -> u8 {
        match self {
            Self::Esp32(b) => CameraLlBackend::dma_align(b),
            Self::Esp32S2(b) => CameraLlBackend::dma_align(b),
            Self::Esp32S3(b) => CameraLlBackend::dma_align(b),
            Self::Esp32S31(b) => CameraLlBackend::dma_align(b),
        }
    }

    fn vsync_intr_enable(&mut self, en: bool) {
        match self {
            Self::Esp32(b) => CameraLlBackend::vsync_intr_enable(b, en),
            Self::Esp32S2(b) => CameraLlBackend::vsync_intr_enable(b, en),
            Self::Esp32S3(b) => CameraLlBackend::vsync_intr_enable(b, en),
            Self::Esp32S31(b) => CameraLlBackend::vsync_intr_enable(b, en),
        }
    }

    fn start_simulated(&mut self, dma_cfg: &DmaSizeConfig) -> Result<(), CameraError> {
        match self {
            Self::Esp32(b) => b.start_simulated(dma_cfg),
            Self::Esp32S2(b) => b.start_simulated(dma_cfg),
            Self::Esp32S3(b) => b.start_simulated(dma_cfg),
            Self::Esp32S31(b) => b.start_simulated(dma_cfg),
        }
    }

    fn stop(&mut self) -> bool {
        match self {
            Self::Esp32(b) => CameraLlBackend::stop(b),
            Self::Esp32S2(b) => CameraLlBackend::stop(b),
            Self::Esp32S3(b) => CameraLlBackend::stop(b),
            Self::Esp32S31(b) => CameraLlBackend::stop(b),
        }
    }

    fn deinit(&mut self) -> Result<(), CameraError> {
        match self {
            Self::Esp32(b) => CameraLlBackend::deinit(b),
            Self::Esp32S2(b) => CameraLlBackend::deinit(b),
            Self::Esp32S3(b) => CameraLlBackend::deinit(b),
            Self::Esp32S31(b) => CameraLlBackend::deinit(b),
        }
    }

    fn is_running(&self) -> bool {
        match self {
            Self::Esp32(b) => CameraLlBackend::is_running(b),
            Self::Esp32S2(b) => CameraLlBackend::is_running(b),
            Self::Esp32S3(b) => CameraLlBackend::is_running(b),
            Self::Esp32S31(b) => CameraLlBackend::is_running(b),
        }
    }

    fn unpack_dma_chunk(
        &self,
        dst: &mut [u8],
        src: &[u8],
        psram_mode: bool,
    ) -> Result<usize, CameraError> {
        match self {
            Self::Esp32(b) => b.unpack_dma_chunk(dst, src, psram_mode),
            Self::Esp32S2(b) => b.unpack_dma_chunk(dst, src, psram_mode),
            Self::Esp32S3(b) => b.unpack_dma_chunk(dst, src, psram_mode),
            Self::Esp32S31(b) => b.unpack_dma_chunk(dst, src, psram_mode),
        }
    }
}
