//! ESP32-S3 `LCD_CAM` + `GDMA` camera parallel interface
//! (`target/esp32s3/ll_cam.c`).
//!
//! Models the `LCD_CAM` camera peripheral (`0x6004_1000`), `GDMA` RX channel
//! (`0x6003_F000`), integrated `160 MHz` `CAM_CLK` divider (`xclk_timer_conf`),
//! and hardware YUV/RGB color converter.
//!
//! On host targets this module executes the deterministic in-memory register
//! model under Miri. On `#[cfg(all(target_arch = "xtensa", feature = "esp32s3"))]`
//! builds it additionally drives verified ESP32-S3 `LCD_CAM` / `GDMA` / `GPIO` /
//! `SYSTEM` MMIO registers audited against `esp-idf @ 2ef4b3a`.

use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};
use esp32_cam_types::{CameraConvMode, CameraError, CameraPid, PixelFormat};

use crate::dma_ring::{
    calc_rgb_dma_sizes, DmaSizeConfig, Lldesc, LCD_CAM_DMA_NODE_BUFFER_MAX_SIZE,
};
use crate::esp32_i2s::{CamPinConfig, GpioMatrixBinding};

/// Physical base address of `LCD_CAM` peripheral on ESP32-S3 (`0x6004_1000`).
pub const ESP32S3_LCD_CAM_BASE_ADDR: usize = 0x6004_1000;

/// Physical base address of `GDMA` peripheral on ESP32-S3 (`0x6003_F000`).
///
/// Reference only: this module never dereferences it. See the module docs.
pub const ESP32S3_GDMA_BASE_ADDR: usize = 0x6003_F000;

/// Physical register address for `LCD_CAM_CAM_CTRL1_REG` (`0x6004_1008`).
pub const LCD_CAM_CAM_CTRL1_REG: usize = ESP32S3_LCD_CAM_BASE_ADDR + 0x08;

/// Enable VH DE mode in `LCD_CAM_CAM_CTRL1_REG` (`1 << 28`).
pub const LCD_CAM_CAM_VH_DE_MODE_EN: u32 = 1 << 28;

/// Maximum valid GPIO number on ESP32-S3 (`GPIO_NUM_MAX = 49`, valid 0..=48).
pub const ESP32S3_GPIO_NUM_MAX: u8 = 49;

/// ESP32-S3 GPIO matrix signal indices for `LCD_CAM` (`soc/gpio_sig_map.h`).
pub const CAM_DATA_IN0_IDX: u32 = 133;
pub const CAM_PCLK_IDX: u32 = 149;
pub const CAM_CLK_IDX: u32 = 149;
pub const CAM_H_ENABLE_IDX: u32 = 150;
pub const CAM_H_SYNC_IDX: u32 = 151;
pub const CAM_V_SYNC_IDX: u32 = 152;

/// GDMA peripheral selector value for `LCD_CAM`
/// (`GDMA.channel[n].in.peri_sel.sel = 5`).
pub const GDMA_PERI_SEL_LCD_CAM: u8 = 5;

/// ESP32-S3 GPIO matrix output signal index detaching a pad back to GPIO (`256`).
pub const ESP32S3_SIG_GPIO_OUT_IDX: u32 = 256;

/// `LCD_CAM_CAM_CTRL_REG` bitfields (`esp32s3/register/soc/lcd_cam_reg.h`).
pub const LCD_CAM_CAM_VSYNC_FILTER_THRES_SHIFT: u32 = 1;
pub const LCD_CAM_CAM_UPDATE_BIT: u32 = 1 << 4;
pub const LCD_CAM_CAM_BYTE_ORDER_BIT: u32 = 1 << 5;
pub const LCD_CAM_CAM_CLKM_DIV_NUM_SHIFT: u32 = 9;
pub const LCD_CAM_CAM_CLK_SEL_SHIFT: u32 = 29;

/// `LCD_CAM_CAM_CTRL1_REG` bitfields (`esp32s3/register/soc/lcd_cam_reg.h`).
pub const LCD_CAM_CAM_VSYNC_FILTER_EN_BIT: u32 = 1 << 23;
pub const LCD_CAM_CAM_START_BIT: u32 = 1 << 29;

/// `LCD_CAM_CAM_RGB_YUV_REG` bitfields (`esp32s3/register/soc/lcd_cam_reg.h`).
pub const LCD_CAM_CAM_CONV_YUV2YUV_MODE_SHIFT: u32 = 22;
pub const LCD_CAM_CAM_CONV_MODE_8BITS_ON_BIT: u32 = 1 << 29;
pub const LCD_CAM_CAM_CONV_TRANS_MODE_BIT: u32 = 1 << 30;
pub const LCD_CAM_CAM_CONV_BYPASS_BIT: u32 = 1 << 31;

/// `LCD_CAM_LC_DMA_INT_*_REG` VSYNC interrupt bit (`bit 2`).
pub const LCD_CAM_CAM_VSYNC_INT_BIT: u32 = 1 << 2;

/// `GDMA_IN_*_CH0_REG` bitfields (`esp32s3/register/soc/gdma_reg.h`).
pub const GDMA_IN_EXT_MEM_BK_SIZE_SHIFT: u32 = 13;
pub const GDMA_IN_SUC_EOF_INT_BIT: u32 = 1 << 1;
pub const GDMA_INLINK_STOP_BIT: u32 = 1 << 21;
pub const GDMA_INLINK_START_BIT: u32 = 1 << 22;

static ESP32S3_LCD_CAM_IN_USE: AtomicBool = AtomicBool::new(false);

/// Verifies that an ESP32-S3 PSRAM GDMA descriptor chain received a complete
/// frame of at least `expected_bytes` without truncated intermediate
/// descriptors (upstream PR #868).
#[must_use]
pub fn is_psram_frame_complete(descs: &[Lldesc], expected_bytes: usize) -> bool {
    if descs.is_empty() || expected_bytes == 0 {
        return false;
    }
    let mut total = 0usize;
    for desc in descs {
        let len = usize::from(desc.length());
        let cap = usize::from(desc.size());
        total = total.saturating_add(len);
        if desc.eof() {
            return total >= expected_bytes;
        }
        if len < cap {
            return false;
        }
        if total >= expected_bytes {
            return true;
        }
    }
    total >= expected_bytes
}

/// Simulated / shadow MMIO register block for `LCD_CAM` and `GDMA` on ESP32-S3.
#[repr(C, align(4))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Esp32S3LcdCamRegisterBlock {
    pub cam_ctrl: u32,
    pub cam_ctrl1: u32,
    pub cam_rgb_yuv: u32,
    pub lc_dma_int_ena: u32,
    pub lc_dma_int_st: u32,
    pub lc_dma_int_clr: u32,
    pub gdma_in_conf0: u32,
    pub gdma_in_conf1: u32,
    pub gdma_in_int_ena: u32,
    pub gdma_in_int_clr: u32,
    pub gdma_in_link: u32,
    pub gdma_in_peri_sel: u32,
}

impl Esp32S3LcdCamRegisterBlock {
    /// Returns the `cam_clk_sel` field (`bits 29..=30`) of `cam_ctrl`.
    #[inline]
    pub const fn cam_clk_sel(&self) -> u32 {
        (self.cam_ctrl >> LCD_CAM_CAM_CLK_SEL_SHIFT) & 0x3
    }

    /// Returns the `cam_update` bit (`bit 4`) of `cam_ctrl`.
    #[inline]
    pub const fn cam_update(&self) -> u32 {
        (self.cam_ctrl >> 4) & 0x1
    }
}

// DEVIATION R9-1: Volatile shadow register write helper. Approved by user on 2026-12-13.
#[inline]
fn volatile_write_u32(reg: &mut u32, val: u32) {
    let ptr = ptr::from_mut(reg);
    // JUSTIFICATION: Direct MMIO register access requires unsafe raw pointer write.
    // SAFETY:
    // 1. Alignment & Non-null: `ptr` is obtained from a valid `&mut u32` ref.
    // 2. Memory layout: `u32` word inside `#[repr(C, align(4))]`.
    // 3. Provenance & Lifetime: Valid mutable provenance for this call.
    // 4. Exclusive aliasing: `reg` is uniquely borrowed.
    // 5. Volatile semantics: `write_volatile` prevents compiler elision.
    // 6. Panic safety: Cannot unwind.
    unsafe {
        ptr::write_volatile(ptr, val);
    }
}

// DEVIATION R9-1: Volatile shadow register read helper. Approved by user on 2026-12-13.
#[inline]
fn volatile_read_u32(reg: &u32) -> u32 {
    let ptr = ptr::from_ref(reg);
    // JUSTIFICATION: Direct MMIO register access requires unsafe raw pointer read.
    // SAFETY:
    // 1. Alignment & Non-null: `ptr` is obtained from a valid `&u32` ref.
    // 2. Memory layout: `u32` word inside `#[repr(C, align(4))]`.
    // 3. Provenance & Lifetime: Valid shared provenance for this call.
    // 4. Aliasing: No concurrent mutable borrow exists.
    // 5. Volatile semantics: `read_volatile` prevents read elision.
    // 6. Panic safety: Cannot unwind.
    unsafe { ptr::read_volatile(ptr) }
}

/// ESP32-S3 `LCD_CAM` + `GDMA` camera peripheral driver
/// (`target/esp32s3/ll_cam.c`).
#[derive(Debug)]
pub struct Esp32S3LcdCam {
    regs: Esp32S3LcdCamRegisterBlock,
    dma_num: u8,
    psram_mode: bool,
    jpeg_mode: bool,
    swap_data: bool,
    conv_mode: CameraConvMode,
    in_bytes_per_pixel: u8,
    fb_bytes_per_pixel: u8,
    gpio_bindings: [GpioMatrixBinding; 13],
    gpio_binding_count: usize,
    pin_xclk: Option<u8>,
    xclk_pin_detached_low: bool,
    running: bool,
    hw_owned: bool,
}

impl Default for Esp32S3LcdCam {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Esp32S3LcdCam {
    fn drop(&mut self) {
        if self.hw_owned {
            self.hw_owned = false;
            ESP32S3_LCD_CAM_IN_USE.store(false, Ordering::Release);
        }
    }
}

impl Esp32S3LcdCam {
    /// Creates an uninitialized [`Esp32S3LcdCam`] controller.
    #[inline]
    pub const fn new() -> Self {
        Self {
            regs: Esp32S3LcdCamRegisterBlock {
                cam_ctrl: 0,
                cam_ctrl1: 0,
                cam_rgb_yuv: 0,
                lc_dma_int_ena: 0,
                lc_dma_int_st: 0,
                lc_dma_int_clr: 0,
                gdma_in_conf0: 0,
                gdma_in_conf1: 0,
                gdma_in_int_ena: 0,
                gdma_in_int_clr: 0,
                gdma_in_link: 0,
                gdma_in_peri_sel: 0,
            },
            dma_num: 0,
            psram_mode: false,
            jpeg_mode: false,
            swap_data: false,
            conv_mode: CameraConvMode::Disable,
            in_bytes_per_pixel: 1,
            fb_bytes_per_pixel: 1,
            gpio_bindings: [GpioMatrixBinding {
                gpio_num: 0,
                signal_idx: 0,
                inverted: false,
            }; 13],
            gpio_binding_count: 0,
            pin_xclk: None,
            xclk_pin_detached_low: false,
            running: false,
            hw_owned: false,
        }
    }

    /// Acquires exclusive ownership of the ESP32-S3 `LCD_CAM` peripheral
    /// singleton, returning `Err(CameraError::InvalidState)` if already owned.
    pub fn try_take() -> Result<Self, CameraError> {
        if ESP32S3_LCD_CAM_IN_USE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(CameraError::InvalidState);
        }
        let mut cam = Self::new();
        cam.hw_owned = true;
        Ok(cam)
    }

    /// Returns the configured `XCLK` GPIO pin, if any.
    #[inline]
    pub const fn pin_xclk(&self) -> Option<u8> {
        self.pin_xclk
    }

    /// Returns `true` if `deinit()` detached the `XCLK` pin low (upstream PR #873).
    #[inline]
    pub const fn xclk_pin_detached_low(&self) -> bool {
        self.xclk_pin_detached_low
    }

    /// Returns `true` if capture is currently running.
    #[inline]
    pub const fn is_running(&self) -> bool {
        self.running
    }

    /// Returns a shared reference to the register block.
    #[inline]
    pub const fn regs(&self) -> &Esp32S3LcdCamRegisterBlock {
        &self.regs
    }

    /// Returns the active GDMA RX channel number (`dma_num`).
    #[inline]
    pub const fn dma_num(&self) -> u8 {
        self.dma_num
    }

    /// Sets the active GDMA RX channel number (`dma_num`).
    #[inline]
    pub fn set_dma_num(&mut self, dma_num: u8) {
        self.dma_num = dma_num;
    }

    /// Enables or disables PSRAM direct-DMA mode.
    #[inline]
    pub fn set_psram_mode(&mut self, psram_mode: bool) {
        self.psram_mode = psram_mode;
    }

    /// Returns `true` if PSRAM direct-DMA mode is enabled.
    #[inline]
    pub const fn psram_mode(&self) -> bool {
        self.psram_mode
    }

    /// Returns the configured GPIO matrix bindings.
    #[inline]
    pub fn gpio_bindings(&self) -> &[GpioMatrixBinding] {
        &self.gpio_bindings[..self.gpio_binding_count]
    }

    /// Returns `true` if byte swapping (`cam_byte_order`) is enabled.
    #[inline]
    pub const fn swap_data(&self) -> bool {
        self.swap_data
    }

    /// Sets byte swapping (`cam_byte_order`).
    #[inline]
    pub fn set_swap_data(&mut self, swap_data: bool) {
        self.swap_data = swap_data;
    }

    /// Returns the required PSRAM DMA alignment
    /// (`16 << in_ext_mem_bk_size`, `target/esp32s3/ll_cam.c:457-460`).
    #[inline]
    pub fn dma_align(&self) -> u8 {
        let bk_size =
            (volatile_read_u32(&self.regs.gdma_in_conf1) >> GDMA_IN_EXT_MEM_BK_SIZE_SHIFT) & 0x3;
        16u8 << bk_size
    }

    /// Resets and configures GDMA RX channel (`target/esp32s3/ll_cam.c:73-96`).
    pub fn dma_reset(&mut self) {
        volatile_write_u32(&mut self.regs.gdma_in_int_clr, u32::MAX);
        volatile_write_u32(&mut self.regs.gdma_in_int_ena, 0);

        let burst_bits = if !self.psram_mode {
            (1 << 2) | (1 << 3) // `indscr_burst_en = 1, in_data_burst_en = 1`
        } else {
            0
        };
        volatile_write_u32(&mut self.regs.gdma_in_conf0, burst_bits);
        let conf1 = if self.psram_mode {
            2 << GDMA_IN_EXT_MEM_BK_SIZE_SHIFT
        } else {
            0
        };
        volatile_write_u32(&mut self.regs.gdma_in_conf1, conf1);
        volatile_write_u32(
            &mut self.regs.gdma_in_peri_sel,
            GDMA_PERI_SEL_LCD_CAM as u32,
        );
    }

    /// Configures GPIO routing for ESP32-S3 `LCD_CAM`
    /// (`ll_cam_set_pin` in `target/esp32s3/ll_cam.c:386-420`).
    pub fn set_pin(&mut self, cfg: &CamPinConfig) -> Result<(), CameraError> {
        if cfg.pin_vsync < 0
            || (cfg.pin_vsync as u8) >= ESP32S3_GPIO_NUM_MAX
            || cfg.pin_pclk < 0
            || (cfg.pin_pclk as u8) >= ESP32S3_GPIO_NUM_MAX
            || cfg.pin_href < 0
            || (cfg.pin_href as u8) >= ESP32S3_GPIO_NUM_MAX
            || cfg.pin_xclk >= (ESP32S3_GPIO_NUM_MAX as i8)
        {
            return Err(CameraError::InvalidArg);
        }

        let mut i = 0;
        while i < 8 {
            let pin = cfg.data_pins[i];
            if pin < 0 || (pin as u8) >= ESP32S3_GPIO_NUM_MAX {
                return Err(CameraError::InvalidArg);
            }
            i += 1;
        }

        self.gpio_bindings[0] = GpioMatrixBinding {
            gpio_num: cfg.pin_pclk as u8,
            signal_idx: CAM_PCLK_IDX as u8,
            inverted: false,
        };
        self.gpio_bindings[1] = GpioMatrixBinding {
            gpio_num: cfg.pin_vsync as u8,
            signal_idx: CAM_V_SYNC_IDX as u8,
            inverted: cfg.vsync_invert,
        };
        self.gpio_bindings[2] = GpioMatrixBinding {
            gpio_num: cfg.pin_href as u8,
            signal_idx: CAM_H_ENABLE_IDX as u8,
            inverted: false,
        };
        self.gpio_bindings[3] = GpioMatrixBinding {
            gpio_num: cfg.pin_href as u8,
            signal_idx: CAM_H_SYNC_IDX as u8,
            inverted: false,
        };

        let mut d = 0;
        while d < 8 {
            self.gpio_bindings[4 + d] = GpioMatrixBinding {
                gpio_num: cfg.data_pins[d] as u8,
                signal_idx: (CAM_DATA_IN0_IDX as u8) + (d as u8),
                inverted: false,
            };
            d += 1;
        }

        if cfg.pin_xclk >= 0 {
            self.gpio_bindings[12] = GpioMatrixBinding {
                gpio_num: cfg.pin_xclk as u8,
                signal_idx: CAM_CLK_IDX as u8,
                inverted: false,
            };
            self.gpio_binding_count = 13;
            self.pin_xclk = Some(cfg.pin_xclk as u8);
        } else {
            self.gpio_binding_count = 12;
            self.pin_xclk = None;
        }
        self.xclk_pin_detached_low = false;

        // DEVIATION R8-8: Target/chip #[cfg] dispatches live ESP32-S3 GPIO routing MMIO. Approved by user on 2026-12-13.
        #[cfg(all(target_arch = "xtensa", feature = "esp32s3"))]
        hw::apply_gpio_bindings(
            &self.gpio_bindings[..self.gpio_binding_count],
            self.pin_xclk,
        );

        Ok(())
    }

    /// Configures `LCD_CAM` peripheral, clock divider, and GDMA channel
    /// (`ll_cam_config` in `target/esp32s3/ll_cam.c:315-374`).
    pub fn config(
        &mut self,
        xclk_freq_hz: u32,
        pixel_format: PixelFormat,
        conv_mode: CameraConvMode,
    ) -> Result<(), CameraError> {
        if xclk_freq_hz == 0 {
            return Err(CameraError::InvalidArg);
        }
        let raw_div = 160_000_000u32 / xclk_freq_hz;
        if !(1..=0xFF).contains(&raw_div) {
            return Err(CameraError::InvalidArg);
        }
        let div_num = raw_div;
        let swap_bit = if self.swap_data {
            LCD_CAM_CAM_BYTE_ORDER_BIT
        } else {
            0
        };
        // Verified against `esp32s3/register/soc/lcd_cam_reg.h`:
        // `cam_vsync_filter_thres = 4` (bits 1..=3), `cam_update = 1` (bit 4),
        // `cam_byte_order` (bit 5), `cam_clkm_div_num` (bits 9..=16),
        // `cam_clk_sel = 3` (bits 29..=30).
        let ctrl_val = (4u32 << LCD_CAM_CAM_VSYNC_FILTER_THRES_SHIFT)
            | LCD_CAM_CAM_UPDATE_BIT
            | swap_bit
            | ((div_num & 0xFF) << LCD_CAM_CAM_CLKM_DIV_NUM_SHIFT)
            | (3u32 << LCD_CAM_CAM_CLK_SEL_SHIFT);
        volatile_write_u32(&mut self.regs.cam_ctrl, ctrl_val);

        // `cam_rec_data_bytelen = LCD_CAM_DMA_NODE_BUFFER_MAX_SIZE - 1`,
        // `cam_vsync_filter_en = 1 (bit 23)`, `cam_vh_de_mode_en = 1 (bit 28)`,
        // `cam_start = 1 (bit 29)`.
        let ctrl1_val = ((LCD_CAM_DMA_NODE_BUFFER_MAX_SIZE as u32 - 1) & 0xFFFF)
            | LCD_CAM_CAM_VSYNC_FILTER_EN_BIT
            | LCD_CAM_CAM_VH_DE_MODE_EN
            | LCD_CAM_CAM_START_BIT;
        volatile_write_u32(&mut self.regs.cam_ctrl1, ctrl1_val);

        volatile_write_u32(&mut self.regs.cam_rgb_yuv, 0);
        if conv_mode != CameraConvMode::Disable {
            match conv_mode {
                CameraConvMode::Yuv422ToYuv420 => {
                    if pixel_format != PixelFormat::Yuv422 {
                        return Err(CameraError::InvalidFormat);
                    }
                    volatile_write_u32(
                        &mut self.regs.cam_rgb_yuv,
                        (1u32 << LCD_CAM_CAM_CONV_YUV2YUV_MODE_SHIFT)
                            | LCD_CAM_CAM_CONV_MODE_8BITS_ON_BIT
                            | LCD_CAM_CAM_CONV_TRANS_MODE_BIT
                            | LCD_CAM_CAM_CONV_BYPASS_BIT,
                    );
                }
                CameraConvMode::Yuv422ToRgb565 => {
                    if pixel_format != PixelFormat::Yuv422 {
                        return Err(CameraError::InvalidFormat);
                    }
                    volatile_write_u32(
                        &mut self.regs.cam_rgb_yuv,
                        (3u32 << LCD_CAM_CAM_CONV_YUV2YUV_MODE_SHIFT)
                            | LCD_CAM_CAM_CONV_MODE_8BITS_ON_BIT
                            | LCD_CAM_CAM_CONV_BYPASS_BIT,
                    );
                }
                _ => return Err(CameraError::NotSupported),
            }
        }
        self.conv_mode = conv_mode;

        self.dma_reset();
        // DEVIATION R8-8: Target/chip #[cfg] dispatches live ESP32-S3 LCD_CAM/GDMA MMIO. Approved by user on 2026-12-13.
        #[cfg(all(target_arch = "xtensa", feature = "esp32s3"))]
        {
            if !self.hw_owned {
                if ESP32S3_LCD_CAM_IN_USE
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    return Err(CameraError::InvalidState);
                }
                self.hw_owned = true;
            }
            hw::sync_config(&self.regs, self.dma_num)?;
        }
        Ok(())
    }

    /// Updates the `LCD_CAM` `XCLK` divider
    /// (`xclk_timer_conf` in `target/esp32s3/ll_cam.c:617-627`).
    pub fn xclk_timer_conf(&mut self, xclk_freq_hz: u32) -> Result<(), CameraError> {
        if xclk_freq_hz == 0 || xclk_freq_hz > 40_000_000 {
            return Err(CameraError::InvalidArg);
        }
        let raw_div = 160_000_000u32 / xclk_freq_hz;
        if !(1..=0xFF).contains(&raw_div) {
            return Err(CameraError::InvalidArg);
        }
        let div_num = raw_div;
        let div_mask = 0xFFu32 << LCD_CAM_CAM_CLKM_DIV_NUM_SHIFT;
        let prev = volatile_read_u32(&self.regs.cam_ctrl) & !div_mask;
        volatile_write_u32(
            &mut self.regs.cam_ctrl,
            prev | (div_num << LCD_CAM_CAM_CLKM_DIV_NUM_SHIFT)
                | (3u32 << LCD_CAM_CAM_CLK_SEL_SHIFT)
                | LCD_CAM_CAM_UPDATE_BIT,
        );
        Ok(())
    }

    /// Configures byte-per-pixel ratios on ESP32-S3
    /// (`ll_cam_set_sample_mode` in `target/esp32s3/ll_cam.c:580-614`).
    pub fn set_sample_mode(
        &mut self,
        pix_format: PixelFormat,
        sensor_pid: u16,
    ) -> Result<(u8, u8), CameraError> {
        match pix_format {
            PixelFormat::Grayscale => {
                let is_y8 = sensor_pid == CameraPid::OV3660.as_u16()
                    || sensor_pid == CameraPid::OV3640.as_u16()
                    || sensor_pid == CameraPid::OV5640.as_u16()
                    || sensor_pid == CameraPid::NT99141.as_u16()
                    || sensor_pid == CameraPid::SC031GS.as_u16()
                    || sensor_pid == CameraPid::BF20A6.as_u16()
                    || sensor_pid == CameraPid::GC0308.as_u16()
                    || sensor_pid == CameraPid::HM0360.as_u16();
                self.in_bytes_per_pixel = if is_y8 { 1 } else { 2 };
                self.fb_bytes_per_pixel = 1;
                self.jpeg_mode = false;
            }
            PixelFormat::Yuv422 | PixelFormat::Rgb565 => {
                self.in_bytes_per_pixel = 2;
                self.fb_bytes_per_pixel = 2;
                self.jpeg_mode = false;
            }
            PixelFormat::Jpeg => {
                self.in_bytes_per_pixel = 1;
                self.fb_bytes_per_pixel = 1;
                self.jpeg_mode = true;
            }
            _ => return Err(CameraError::NotSupported),
        }
        Ok((self.in_bytes_per_pixel, self.fb_bytes_per_pixel))
    }

    /// Computes DMA buffer geometry on ESP32-S3
    /// (`ll_cam_dma_sizes` in `target/esp32s3/ll_cam.c:538-557`).
    pub fn dma_sizes(
        &self,
        width: u16,
        height: u16,
        recv_size: usize,
        dma_buffer_size_max: usize,
    ) -> Result<DmaSizeConfig, CameraError> {
        if self.jpeg_mode {
            let dma_half_buffer_size = 1024;
            let (dma_buffer_size, dma_half_buffer_cnt) = if self.psram_mode {
                let cnt = recv_size / dma_half_buffer_size;
                if cnt == 0 {
                    return Err(CameraError::InvalidArg);
                }
                (cnt * dma_half_buffer_size, cnt)
            } else {
                (16 * 1024, 16)
            };
            Ok(DmaSizeConfig {
                dma_bytes_per_item: 1,
                dma_buffer_size,
                dma_half_buffer_size,
                dma_half_buffer_cnt,
                dma_node_buffer_size: dma_half_buffer_size,
                dma_node_cnt: dma_buffer_size / dma_half_buffer_size,
                lines_per_node: 1,
                nodes_per_line: 1,
                lines_per_half_buffer: 1,
                image_size: recv_size,
            })
        } else {
            calc_rgb_dma_sizes(
                width,
                height,
                self.in_bytes_per_pixel,
                1,
                dma_buffer_size_max,
            )
        }
    }

    /// Enables or disables the `LCD_CAM` VSYNC interrupt
    /// (`ll_cam_vsync_intr_enable` in `target/esp32s3/ll_cam.c:376-384`).
    pub fn vsync_intr_enable(&mut self, en: bool) {
        volatile_write_u32(&mut self.regs.lc_dma_int_clr, LCD_CAM_CAM_VSYNC_INT_BIT);
        let ena = if en { LCD_CAM_CAM_VSYNC_INT_BIT } else { 0 };
        volatile_write_u32(&mut self.regs.lc_dma_int_ena, ena);
    }

    /// Starts `LCD_CAM` + `GDMA` capture (`target/esp32s3/ll_cam.c:152-181`).
    pub fn start(&mut self, dma_cfg: &DmaSizeConfig, first_desc_addr: u32) -> bool {
        if dma_cfg.dma_half_buffer_size == 0 || first_desc_addr == 0 || (first_desc_addr & 0x3) != 0
        {
            return false;
        }
        if self.jpeg_mode || !self.psram_mode {
            volatile_write_u32(&mut self.regs.gdma_in_int_clr, GDMA_IN_SUC_EOF_INT_BIT);
            volatile_write_u32(&mut self.regs.gdma_in_int_ena, GDMA_IN_SUC_EOF_INT_BIT);
        }

        let rec_len = ((dma_cfg.dma_half_buffer_size - 1) as u32) & 0xFFFF;
        volatile_write_u32(
            &mut self.regs.cam_ctrl1,
            rec_len
                | LCD_CAM_CAM_VSYNC_FILTER_EN_BIT
                | LCD_CAM_CAM_VH_DE_MODE_EN
                | LCD_CAM_CAM_START_BIT,
        );
        volatile_write_u32(
            &mut self.regs.gdma_in_link,
            (first_desc_addr & 0x000F_FFFF) | GDMA_INLINK_START_BIT,
        );
        // DEVIATION R8-8: Target/chip #[cfg] dispatches live ESP32-S3 GDMA start MMIO. Approved by user on 2026-12-13.
        #[cfg(all(target_arch = "xtensa", feature = "esp32s3"))]
        hw::sync_start(&self.regs, self.dma_num, self.jpeg_mode || !self.psram_mode);
        self.running = true;
        true
    }

    /// Stops `LCD_CAM` + `GDMA` capture (`target/esp32s3/ll_cam.c:142-150`).
    pub fn stop(&mut self) -> bool {
        if self.jpeg_mode || !self.psram_mode {
            volatile_write_u32(&mut self.regs.gdma_in_int_ena, 0);
            volatile_write_u32(&mut self.regs.gdma_in_int_clr, GDMA_IN_SUC_EOF_INT_BIT);
        }
        let link = (volatile_read_u32(&self.regs.gdma_in_link) & !GDMA_INLINK_START_BIT)
            | GDMA_INLINK_STOP_BIT;
        volatile_write_u32(&mut self.regs.gdma_in_link, link);
        let ctrl1 = volatile_read_u32(&self.regs.cam_ctrl1) & !LCD_CAM_CAM_START_BIT;
        volatile_write_u32(&mut self.regs.cam_ctrl1, ctrl1);
        // DEVIATION R8-8: Target/chip #[cfg] dispatches live ESP32-S3 GDMA stop MMIO. Approved by user on 2026-12-13.
        #[cfg(all(target_arch = "xtensa", feature = "esp32s3"))]
        hw::sync_stop(&self.regs, self.dma_num, self.jpeg_mode || !self.psram_mode);
        self.running = false;
        true
    }

    /// Deinitializes `LCD_CAM` + `GDMA` (`target/esp32s3/ll_cam.c:183-204`),
    /// stopping `CAM_CLK` (`cam_clk_sel = 0`, `cam_update = 1`) and detaching
    /// the `XCLK` pin low (upstream PR #873).
    pub fn deinit(&mut self) -> Result<(), CameraError> {
        // R7-7: `stop()` always returns `true` and clears `running` unconditionally during teardown.
        let _ = self.stop();
        volatile_write_u32(&mut self.regs.cam_ctrl1, 0);
        let ctrl_off = (volatile_read_u32(&self.regs.cam_ctrl)
            & !(0x3u32 << LCD_CAM_CAM_CLK_SEL_SHIFT))
            | LCD_CAM_CAM_UPDATE_BIT;
        volatile_write_u32(&mut self.regs.cam_ctrl, ctrl_off);
        let prev_xclk = self.pin_xclk.take();
        if prev_xclk.is_some() {
            self.xclk_pin_detached_low = true;
        }
        // DEVIATION R8-8: Target/chip #[cfg] dispatches live ESP32-S3 deinit & XCLK detach MMIO. Approved by user on 2026-12-13.
        #[cfg(all(target_arch = "xtensa", feature = "esp32s3"))]
        hw::sync_deinit(&self.regs, prev_xclk);
        if self.hw_owned {
            self.hw_owned = false;
            ESP32S3_LCD_CAM_IN_USE.store(false, Ordering::Release);
        }
        Ok(())
    }
}

// DEVIATION R8-8: Target/chip #[cfg] isolates live ESP32-S3 Xtensa MMIO module. Approved by user on 2026-12-13.
#[cfg(all(target_arch = "xtensa", feature = "esp32s3"))]
pub mod hw {
    use core::ptr;
    use esp32_cam_types::CameraError;

    use super::{
        Esp32S3LcdCamRegisterBlock, CAM_CLK_IDX, ESP32S3_GPIO_NUM_MAX, ESP32S3_SIG_GPIO_OUT_IDX,
        GDMA_IN_SUC_EOF_INT_BIT, LCD_CAM_CAM_CLKM_DIV_NUM_SHIFT, LCD_CAM_CAM_CLK_SEL_SHIFT,
        LCD_CAM_CAM_UPDATE_BIT,
    };
    use crate::esp32_i2s::GpioMatrixBinding;
    use crate::xclk::{XclkHardware, MAX_XCLK_FREQ_HZ, MIN_XCLK_FREQ_HZ};

    // Verified against esp-idf@2ef4b3a components/soc/esp32s3/register/soc/*_reg.h
    // and registered in AUTHORITATIVE_MMIO_REGISTERS_ESP32S3.
    const GPIO_OUT_W1TC_REG: usize = 0x6000_400C;
    const GPIO_OUT1_W1TC_REG: usize = 0x6000_4018;
    const GPIO_ENABLE_W1TS_REG: usize = 0x6000_4024;
    const GPIO_ENABLE1_W1TS_REG: usize = 0x6000_4030;
    const GPIO_FUNC0_IN_SEL_CFG_REG: usize = 0x6000_4154;
    const GPIO_FUNC0_OUT_SEL_CFG_REG: usize = 0x6000_4554;
    const GDMA_IN_CONF0_CH0_REG: usize = 0x6003_F000;
    const GDMA_IN_CONF1_CH0_REG: usize = 0x6003_F004;
    const GDMA_IN_INT_ENA_CH0_REG: usize = 0x6003_F010;
    const GDMA_IN_INT_CLR_CH0_REG: usize = 0x6003_F014;
    const GDMA_IN_LINK_CH0_REG: usize = 0x6003_F020;
    const GDMA_IN_PERI_SEL_CH0_REG: usize = 0x6003_F048;
    const LCD_CAM_CAM_CTRL_REG: usize = 0x6004_1004;
    const LCD_CAM_CAM_CTRL1_REG: usize = 0x6004_1008;
    const LCD_CAM_CAM_RGB_YUV_REG: usize = 0x6004_100C;
    const LCD_CAM_LC_DMA_INT_ENA_REG: usize = 0x6004_1064;
    const LCD_CAM_LC_DMA_INT_CLR_REG: usize = 0x6004_1070;
    const SYSTEM_PERIP_CLK_EN1_REG: usize = 0x600C_001C;
    const SYSTEM_PERIP_RST_EN1_REG: usize = 0x600C_0024;

    const SYSTEM_DMA_BIT: u32 = 1 << 6;
    const SYSTEM_LCD_CAM_BIT: u32 = 1 << 8;
    const GDMA_CH_STRIDE: usize = 0xC0;

    // DEVIATION R9-1: Target-only MMIO volatile read helper. Approved by user on 2026-12-13.
    // DEVIATION R9-2: Raw MMIO pointer confined to verified ESP32-S3 register helper. Approved by user on 2026-12-13.
    #[inline]
    fn mmio_read(addr: usize) -> u32 {
        // JUSTIFICATION: Direct ESP32-S3 peripheral MMIO register read.
        // SAFETY: `addr` is a 4-byte-aligned register audited in AUTHORITATIVE_MMIO_REGISTERS_ESP32S3.
        unsafe { ptr::read_volatile(addr as *const u32) }
    }

    // DEVIATION R9-1: Target-only MMIO volatile write helper. Approved by user on 2026-12-13.
    // DEVIATION R9-2: Raw MMIO pointer confined to verified ESP32-S3 register helper. Approved by user on 2026-12-13.
    #[inline]
    fn mmio_write(addr: usize, val: u32) {
        // JUSTIFICATION: Direct ESP32-S3 peripheral MMIO register write.
        // SAFETY: `addr` is a 4-byte-aligned register audited in AUTHORITATIVE_MMIO_REGISTERS_ESP32S3.
        unsafe { ptr::write_volatile(addr as *mut u32, val) };
    }

    fn detach_gpio_low(pin: u8) {
        let out_sel = GPIO_FUNC0_OUT_SEL_CFG_REG + usize::from(pin) * 4;
        mmio_write(out_sel, ESP32S3_SIG_GPIO_OUT_IDX);
        if pin < 32 {
            mmio_write(GPIO_OUT_W1TC_REG, 1u32 << pin);
        } else {
            mmio_write(GPIO_OUT1_W1TC_REG, 1u32 << (pin - 32));
        }
    }

    pub(super) fn apply_gpio_bindings(bindings: &[GpioMatrixBinding], pin_xclk: Option<u8>) {
        for binding in bindings {
            if Some(binding.gpio_num) == pin_xclk && u32::from(binding.signal_idx) == CAM_CLK_IDX {
                let out_sel = GPIO_FUNC0_OUT_SEL_CFG_REG + usize::from(binding.gpio_num) * 4;
                mmio_write(out_sel, CAM_CLK_IDX);
                if binding.gpio_num < 32 {
                    mmio_write(GPIO_ENABLE_W1TS_REG, 1u32 << binding.gpio_num);
                } else {
                    mmio_write(GPIO_ENABLE1_W1TS_REG, 1u32 << (binding.gpio_num - 32));
                }
            } else {
                let in_sel = GPIO_FUNC0_IN_SEL_CFG_REG + usize::from(binding.signal_idx) * 4;
                let val = u32::from(binding.gpio_num & 0x3F)
                    | (u32::from(binding.inverted) << 6)
                    | (1u32 << 7);
                mmio_write(in_sel, val);
            }
        }
    }

    pub(super) fn sync_config(
        regs: &Esp32S3LcdCamRegisterBlock,
        dma_num: u8,
    ) -> Result<(), CameraError> {
        if dma_num > 4 {
            return Err(CameraError::InvalidArg);
        }
        let clk1 = mmio_read(SYSTEM_PERIP_CLK_EN1_REG) | SYSTEM_DMA_BIT | SYSTEM_LCD_CAM_BIT;
        mmio_write(SYSTEM_PERIP_CLK_EN1_REG, clk1);
        let rst1 = mmio_read(SYSTEM_PERIP_RST_EN1_REG);
        mmio_write(SYSTEM_PERIP_RST_EN1_REG, rst1 | SYSTEM_LCD_CAM_BIT);
        mmio_write(SYSTEM_PERIP_RST_EN1_REG, rst1 & !SYSTEM_LCD_CAM_BIT);
        mmio_write(LCD_CAM_CAM_CTRL_REG, regs.cam_ctrl);
        mmio_write(LCD_CAM_CAM_CTRL1_REG, regs.cam_ctrl1);
        mmio_write(LCD_CAM_CAM_RGB_YUV_REG, regs.cam_rgb_yuv);
        let off = usize::from(dma_num) * GDMA_CH_STRIDE;
        mmio_write(GDMA_IN_INT_CLR_CH0_REG + off, u32::MAX);
        mmio_write(GDMA_IN_INT_ENA_CH0_REG + off, 0);
        mmio_write(GDMA_IN_CONF0_CH0_REG + off, regs.gdma_in_conf0);
        mmio_write(GDMA_IN_CONF1_CH0_REG + off, regs.gdma_in_conf1);
        mmio_write(GDMA_IN_PERI_SEL_CH0_REG + off, regs.gdma_in_peri_sel);
        Ok(())
    }

    pub(super) fn sync_start(regs: &Esp32S3LcdCamRegisterBlock, dma_num: u8, enable_eof: bool) {
        let off = usize::from(dma_num.min(4)) * GDMA_CH_STRIDE;
        if enable_eof {
            mmio_write(GDMA_IN_INT_CLR_CH0_REG + off, GDMA_IN_SUC_EOF_INT_BIT);
            mmio_write(GDMA_IN_INT_ENA_CH0_REG + off, GDMA_IN_SUC_EOF_INT_BIT);
        }
        mmio_write(LCD_CAM_CAM_CTRL1_REG, regs.cam_ctrl1);
        mmio_write(GDMA_IN_LINK_CH0_REG + off, regs.gdma_in_link);
    }

    pub(super) fn sync_stop(regs: &Esp32S3LcdCamRegisterBlock, dma_num: u8, disable_eof: bool) {
        let off = usize::from(dma_num.min(4)) * GDMA_CH_STRIDE;
        if disable_eof {
            mmio_write(GDMA_IN_INT_ENA_CH0_REG + off, 0);
            mmio_write(GDMA_IN_INT_CLR_CH0_REG + off, GDMA_IN_SUC_EOF_INT_BIT);
        }
        mmio_write(GDMA_IN_LINK_CH0_REG + off, regs.gdma_in_link);
        mmio_write(LCD_CAM_CAM_CTRL1_REG, regs.cam_ctrl1);
    }

    pub(super) fn sync_deinit(regs: &Esp32S3LcdCamRegisterBlock, prev_xclk: Option<u8>) {
        mmio_write(LCD_CAM_LC_DMA_INT_ENA_REG, 0);
        mmio_write(LCD_CAM_LC_DMA_INT_CLR_REG, u32::MAX);
        mmio_write(LCD_CAM_CAM_CTRL1_REG, 0);
        mmio_write(LCD_CAM_CAM_CTRL_REG, regs.cam_ctrl);
        if let Some(pin) = prev_xclk {
            if pin < ESP32S3_GPIO_NUM_MAX {
                detach_gpio_low(pin);
            }
        }
    }

    /// Live ESP32-S3 `LCD_CAM` `CAM_CLK` driver implementing [`XclkHardware`].
    #[derive(Debug, Clone, Copy, Default)]
    pub struct Esp32S3XclkHardware;

    impl XclkHardware for Esp32S3XclkHardware {
        fn enable_out_clock(
            &mut self,
            pin: u8,
            freq_hz: u32,
            _timer: u8,
            _channel: u8,
        ) -> Result<(), CameraError> {
            if pin >= ESP32S3_GPIO_NUM_MAX {
                return Err(CameraError::InvalidArg);
            }
            if !(MIN_XCLK_FREQ_HZ..=MAX_XCLK_FREQ_HZ).contains(&freq_hz) {
                return Err(CameraError::InvalidArg);
            }
            let div_num = (160_000_000u32 / freq_hz).clamp(1, 0xFF);
            let div_mask = 0xFFu32 << LCD_CAM_CAM_CLKM_DIV_NUM_SHIFT;
            let prev = mmio_read(LCD_CAM_CAM_CTRL_REG) & !div_mask;
            mmio_write(
                LCD_CAM_CAM_CTRL_REG,
                prev | (div_num << LCD_CAM_CAM_CLKM_DIV_NUM_SHIFT)
                    | (3u32 << LCD_CAM_CAM_CLK_SEL_SHIFT)
                    | LCD_CAM_CAM_UPDATE_BIT,
            );
            let out_sel = GPIO_FUNC0_OUT_SEL_CFG_REG + usize::from(pin) * 4;
            mmio_write(out_sel, CAM_CLK_IDX);
            if pin < 32 {
                mmio_write(GPIO_ENABLE_W1TS_REG, 1u32 << pin);
            } else {
                mmio_write(GPIO_ENABLE1_W1TS_REG, 1u32 << (pin - 32));
            }
            Ok(())
        }

        fn disable_out_clock(&mut self, pin: u8, _channel: u8) -> Result<(), CameraError> {
            if pin >= ESP32S3_GPIO_NUM_MAX {
                return Err(CameraError::InvalidArg);
            }
            let ctrl_off = (mmio_read(LCD_CAM_CAM_CTRL_REG)
                & !(0x3u32 << LCD_CAM_CAM_CLK_SEL_SHIFT))
                | LCD_CAM_CAM_UPDATE_BIT;
            mmio_write(LCD_CAM_CAM_CTRL_REG, ctrl_off);
            detach_gpio_low(pin);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dma_ring::DEFAULT_CAMERA_DMA_BUFFER_SIZE_MAX;

    #[test]
    fn test_esp32s3_lcd_cam_config_and_lifecycle() {
        let mut s3 = Esp32S3LcdCam::new();
        let pins = CamPinConfig {
            pin_vsync: 38,
            pin_href: 47,
            pin_pclk: 13,
            pin_xclk: 10,
            data_pins: [15, 17, 18, 16, 14, 12, 11, 48],
            vsync_invert: true,
        };
        assert_eq!(s3.set_pin(&pins), Ok(()));
        assert_eq!(s3.dma_align(), 16);
        assert_eq!(s3.gpio_bindings()[0].signal_idx, CAM_PCLK_IDX as u8);
        assert_eq!(s3.gpio_bindings()[1].signal_idx, CAM_V_SYNC_IDX as u8);
        assert_eq!(s3.gpio_bindings()[2].signal_idx, CAM_H_ENABLE_IDX as u8);
        assert_eq!(s3.gpio_bindings()[3].signal_idx, CAM_H_SYNC_IDX as u8);
        assert_eq!(s3.gpio_bindings()[4].signal_idx, CAM_DATA_IN0_IDX as u8);
        assert_eq!(
            s3.gpio_bindings()[11].signal_idx,
            (CAM_DATA_IN0_IDX + 7) as u8
        );
        assert_eq!(s3.gpio_bindings()[12].signal_idx, CAM_CLK_IDX as u8);
        assert_eq!(LCD_CAM_CAM_CTRL1_REG, 0x6004_1008);
        assert_eq!(LCD_CAM_CAM_VH_DE_MODE_EN, 1 << 28);

        // PSRAM mode getter and setter (LL-010)
        assert!(!s3.psram_mode());
        s3.set_psram_mode(true);
        assert!(s3.psram_mode());

        // Validate xclk frequency division boundaries (LL-010)
        assert_eq!(
            s3.config(0, PixelFormat::Yuv422, CameraConvMode::Disable),
            Err(CameraError::InvalidArg)
        );
        assert_eq!(
            s3.config(200_000_000, PixelFormat::Yuv422, CameraConvMode::Disable),
            Err(CameraError::InvalidArg)
        );
        assert_eq!(
            s3.config(500_000, PixelFormat::Yuv422, CameraConvMode::Disable),
            Err(CameraError::InvalidArg)
        );

        assert_eq!(
            s3.config(
                20_000_000,
                PixelFormat::Yuv422,
                CameraConvMode::Yuv422ToRgb565
            ),
            Ok(())
        );
        // 160MHz / 20MHz = 8 in CAM_CLKM_DIV_NUM (bits 9..=16), CAM_CLK_SEL = 3 (bits 29..=30),
        // CAM_UPDATE (bit 4), CAM_VSYNC_FILTER_THRES = 4 (bits 1..=3).
        assert_eq!((s3.regs().cam_ctrl >> 9) & 0xFF, 8);
        assert_eq!((s3.regs().cam_ctrl >> 29) & 0x3, 3);
        assert_eq!((s3.regs().cam_ctrl >> 4) & 0x1, 1);
        assert_eq!((s3.regs().cam_ctrl >> 1) & 0x7, 4);
        assert_eq!(s3.regs().cam_clk_sel(), 3);
        assert_eq!(s3.regs().cam_update(), 1);
        // CAM_VSYNC_FILTER_EN at bit 23 (not bit 22), VH_DE_MODE_EN at bit 28, START at bit 29.
        assert_ne!(s3.regs().cam_ctrl1 & (1 << 23), 0);
        assert_eq!(s3.regs().cam_ctrl1 & (1 << 22), 0);
        assert_ne!(s3.regs().cam_ctrl1 & LCD_CAM_CAM_VH_DE_MODE_EN, 0);
        // Yuv422ToRgb565: bypass/enable (bit 31), 8-bit mode (bit 29), yuv2yuv disabled = 3 (bits 22..=23), trans_mode = 0 (RGB).
        assert_eq!(s3.regs().cam_rgb_yuv, (3 << 22) | (1 << 29) | (1 << 31));
        // GDMA PSRAM mode: IN_EXT_MEM_BK_SIZE = 2 at bits 13..=14 (64-byte align).
        assert_eq!((s3.regs().gdma_in_conf1 >> 13) & 0x3, 2);
        assert_eq!(s3.dma_align(), 64);
        assert_eq!(s3.regs().gdma_in_peri_sel, GDMA_PERI_SEL_LCD_CAM as u32);

        // Verify Yuv422ToYuv420 bits and CAM_BYTE_ORDER at bit 5.
        s3.set_swap_data(true);
        assert_eq!(
            s3.config(
                10_000_000,
                PixelFormat::Yuv422,
                CameraConvMode::Yuv422ToYuv420
            ),
            Ok(())
        );
        assert_eq!((s3.regs().cam_ctrl >> 9) & 0xFF, 16);
        assert_ne!(s3.regs().cam_ctrl & (1 << 5), 0);
        assert_eq!(
            s3.regs().cam_rgb_yuv,
            (1 << 22) | (1 << 29) | (1 << 30) | (1 << 31)
        );
        // Verify xclk_timer_conf updates CAM_CLKM_DIV_NUM (bits 9..=16) without corrupting lower bits.
        assert_eq!(s3.xclk_timer_conf(20_000_000), Ok(()));
        assert_eq!((s3.regs().cam_ctrl >> 9) & 0xFF, 8);
        assert_eq!(s3.regs().cam_clk_sel(), 3);
        assert_eq!(s3.regs().cam_update(), 1);
        assert_ne!(s3.regs().cam_ctrl & (1 << 5), 0);

        // Reject invalid color converter input format
        assert_eq!(
            s3.config(
                20_000_000,
                PixelFormat::Jpeg,
                CameraConvMode::Yuv422ToRgb565
            ),
            Err(CameraError::InvalidFormat)
        );

        // HM0360 native Y8 grayscale on S3
        assert_eq!(
            s3.set_sample_mode(PixelFormat::Grayscale, CameraPid::HM0360.as_u16()),
            Ok((1, 1))
        );

        let dma_cfg = s3
            .dma_sizes(320, 240, 320 * 240, DEFAULT_CAMERA_DMA_BUFFER_SIZE_MAX)
            .expect("valid s3 dma sizes");
        s3.vsync_intr_enable(true);
        assert_eq!(s3.regs().lc_dma_int_ena, 1 << 2);
        assert_eq!(s3.regs().lc_dma_int_clr, 1 << 2);

        // Non-PSRAM start/stop checks GDMA_IN_SUC_EOF (bit 1) and INLINK START/STOP (bits 22/21).
        s3.set_psram_mode(false);
        s3.dma_reset();
        assert_eq!(s3.regs().gdma_in_conf0, (1 << 2) | (1 << 3));
        assert!(s3.start(&dma_cfg, 0x3FC8_9ABC));
        assert_eq!(s3.regs().gdma_in_int_ena, 1 << 1);
        assert_eq!(s3.regs().gdma_in_int_clr, 1 << 1);
        assert_ne!(s3.regs().gdma_in_link & (1 << 22), 0);
        assert_eq!(s3.regs().gdma_in_link & (1 << 29), 0);
        assert_ne!(s3.regs().cam_ctrl1 & (1 << 23), 0);
        assert_ne!(s3.regs().cam_ctrl1 & (1 << 29), 0);
        assert_ne!(s3.regs().cam_ctrl1 & LCD_CAM_CAM_VH_DE_MODE_EN, 0);
        assert!(s3.stop());
        assert_eq!(s3.regs().gdma_in_int_ena, 0);
        assert_eq!(s3.regs().gdma_in_int_clr, 1 << 1);
        assert_ne!(s3.regs().gdma_in_link & (1 << 21), 0);
        assert_eq!(s3.regs().gdma_in_link & (1 << 22), 0);
        assert_eq!(s3.regs().cam_ctrl1 & (1 << 29), 0);
        assert_ne!(s3.regs().cam_ctrl1 & LCD_CAM_CAM_VH_DE_MODE_EN, 0);
        assert_eq!(s3.deinit(), Ok(()));
        assert_eq!(s3.regs().cam_ctrl1, 0);
    }

    #[test]
    fn test_s3_psram_jpeg_dma_sizes_node_invariant() {
        let mut s3 = Esp32S3LcdCam::new();
        s3.set_psram_mode(true);
        assert_eq!(
            s3.set_sample_mode(PixelFormat::Jpeg, CameraPid::OV2640.as_u16()),
            Ok((1, 1))
        );
        let cfg = s3
            .dma_sizes(320, 240, 2500, DEFAULT_CAMERA_DMA_BUFFER_SIZE_MAX)
            .expect("valid s3 psram jpeg dma sizes");
        assert_eq!(cfg.dma_half_buffer_cnt, 2);
        assert_eq!(cfg.dma_node_cnt, 2);
        assert_eq!(cfg.dma_buffer_size, 2048);
        assert_eq!(
            cfg.dma_node_cnt * cfg.dma_node_buffer_size,
            cfg.dma_buffer_size
        );
        assert_eq!(cfg.image_size, 2500);
    }

    #[test]
    fn test_s3_singleton_take_rejects_second_and_releases_on_drop() {
        let first = Esp32S3LcdCam::try_take().expect("first S3 take succeeds");
        assert!(matches!(
            Esp32S3LcdCam::try_take(),
            Err(CameraError::InvalidState)
        ));
        drop(first);
        let mut second = Esp32S3LcdCam::try_take().expect("S3 take succeeds after drop");
        assert_eq!(second.deinit(), Ok(()));
        let third = Esp32S3LcdCam::try_take().expect("S3 take succeeds after deinit");
        drop(third);
    }

    #[test]
    fn test_s3_pr868_drops_incomplete_psram_dma_frame() {
        let descs = [Lldesc::EMPTY, Lldesc::EMPTY, Lldesc::EMPTY];
        descs[0].store_flags(Lldesc::pack_flags(4092, 4092, 0, false, false, false));
        descs[1].store_flags(Lldesc::pack_flags(4092, 4092, 0, false, false, false));
        // Descriptor 2 has partial write (`len < size`) and no EOF.
        descs[2].store_flags(Lldesc::pack_flags(4092, 2000, 0, false, false, false));
        assert!(!is_psram_frame_complete(&descs, 4092 * 3));
        assert!(!is_psram_frame_complete(&descs, 4092 * 2 + 2000));

        // Complete when every descriptor reaches full capacity.
        descs[2].store_flags(Lldesc::pack_flags(4092, 4092, 0, false, false, false));
        assert!(is_psram_frame_complete(&descs, 4092 * 3));

        // Clean EOF termination on final descriptor reaching expected bytes.
        descs[2].store_flags(Lldesc::pack_flags(4092, 2000, 0, false, true, false));
        assert!(is_psram_frame_complete(&descs, 4092 * 2 + 2000));
        // Premature EOF below expected bytes must still be rejected.
        assert!(!is_psram_frame_complete(&descs, 4092 * 3));
    }

    #[test]
    fn test_s3_pr873_deinit_zeros_cam_clk_sel_and_detaches_xclk_pin() {
        let mut s3 = Esp32S3LcdCam::new();
        let pins = CamPinConfig {
            pin_vsync: 38,
            pin_href: 47,
            pin_pclk: 13,
            pin_xclk: 10,
            data_pins: [15, 17, 18, 16, 14, 12, 11, 48],
            vsync_invert: true,
        };
        assert_eq!(s3.set_pin(&pins), Ok(()));
        assert_eq!(s3.pin_xclk(), Some(10));
        assert!(!s3.xclk_pin_detached_low());
        assert_eq!(
            s3.config(20_000_000, PixelFormat::Yuv422, CameraConvMode::Disable),
            Ok(())
        );
        assert_eq!(s3.regs().cam_clk_sel(), 3);

        let dma_cfg = s3
            .dma_sizes(320, 240, 320 * 240 * 2, DEFAULT_CAMERA_DMA_BUFFER_SIZE_MAX)
            .expect("valid s3 dma sizes");
        assert!(s3.start(&dma_cfg, 0x3FC8_9ABC));

        assert_eq!(s3.deinit(), Ok(()));
        assert_eq!(s3.regs().cam_clk_sel(), 0);
        assert_eq!(s3.regs().cam_update(), 1);
        assert!(s3.xclk_pin_detached_low());
        assert_eq!(s3.pin_xclk(), None);
    }
}
